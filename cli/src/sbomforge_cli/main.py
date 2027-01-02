"""Typer command-line interface for SBOMForge."""

from __future__ import annotations

import sys
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from sbomforge_core.diff import diff_sbom_contents
from sbomforge_core.emit.cyclonedx import emit_cyclonedx, emit_cyclonedx_vex
from sbomforge_core.emit.reports import emit_csv, emit_html
from sbomforge_core.emit.sarif import emit_sarif
from sbomforge_core.emit.sign import sign_sbom_bytes
from sbomforge_core.emit.spdx import emit_spdx
from sbomforge_core.models import Severity
from sbomforge_core.scanner import scan_project
from sbomforge_core.storage import Storage
from sbomforge_core.validate import (
    validate_cyclonedx_json,
    validate_cyclonedx_xml,
    validate_sbom_file,
    validate_spdx,
)
from sbomforge_core.web_audit import emit_web_audit_html, run_passive_web_audit

# Stable documented exit codes
EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_VALIDATION_FAILED = 3
EXIT_VULN_THRESHOLD = 4
EXIT_LICENSE_POLICY = 5

app = typer.Typer(
    name="sbomforge",
    help="SBOMForge — custom & polyglot SBOM generator, validator, and policy gate.",
    no_args_is_help=True,
)
console = Console(stderr=True)


class OutputFmt(StrEnum):
    CYCLONEDX = "cyclonedx"
    SPDX = "spdx"


@app.command()
def scan(
    path: Annotated[Path, typer.Argument(help="Directory to scan.")],
    format: Annotated[OutputFmt, typer.Option("--format", "-f", help="SBOM format.")] = OutputFmt.CYCLONEDX,
    output: Annotated[Path | None, typer.Option("--output", "-o", help="Output file path (stdout if omitted).")] = None,
    spec_version: Annotated[str, typer.Option("--spec-version", help="CycloneDX spec version (1.7 or 1.6).")] = "1.7",
    xml: Annotated[bool, typer.Option("--xml", help="Emit CycloneDX XML instead of JSON.")] = False,
    tag_value: Annotated[bool, typer.Option("--tag-value", help="Emit SPDX tag-value instead of JSON.")] = False,
    vulns: Annotated[bool, typer.Option("--vulns", help="Query OSV.dev for public third-party PURLs.")] = False,
    offline: Annotated[bool, typer.Option("--offline", help="Disable outbound network calls (use cache only).")] = False,
    deep: Annotated[bool, typer.Option("--deep", help="Opt-in sandboxed native resolver check.")] = False,
    deep_ai: Annotated[bool, typer.Option("--deep-ai", help="Run multi-phase local LLM deep code audit (uses SBOMFORGE_AI_* env vars).")] = False,
    ai_model: Annotated[str | None, typer.Option("--ai-model", help="Override AI model name for --deep-ai.")] = None,
    fail_on: Annotated[Severity | None, typer.Option("--fail-on", help="Exit 4 if vulns meet/exceed severity.")] = None,
    vex_output: Annotated[Path | None, typer.Option("--vex-output", help="Separate CycloneDX VDR/VEX output path.")] = None,
    sign_key: Annotated[Path | None, typer.Option("--sign-key", help="Ed25519 PEM private key for detached signing.")] = None,
    config: Annotated[Path | None, typer.Option("--config", "-c", help="Path to sbomforge.yaml.")] = None,
    db_url: Annotated[str | None, typer.Option("--db-url", help="SQLAlchemy DB URL for OSV cache.")] = None,
    report_html: Annotated[Path | None, typer.Option("--html-report", help="Write HTML summary report.")] = None,
    report_csv: Annotated[Path | None, typer.Option("--csv-report", help="Write CSV summary report.")] = None,
    report_sarif: Annotated[Path | None, typer.Option("--sarif-report", help="Write SARIF 2.1.0 report.")] = None,
) -> None:
    """Scan a software repository and emit a validated CycloneDX or SPDX SBOM."""
    if not path.exists() or not path.is_dir():
        console.print(f"[red]Error:[/red] scan path is not a directory: {path}")
        raise typer.Exit(EXIT_USAGE)

    if format == OutputFmt.CYCLONEDX and spec_version not in {"1.7", "1.6"}:
        console.print(f"[red]Error:[/red] --spec-version must be 1.7 or 1.6 (got {spec_version})")
        raise typer.Exit(EXIT_USAGE)

    if sign_key is not None and not sign_key.is_file():
        console.print(f"[red]Error:[/red] signing key not found: {sign_key}")
        raise typer.Exit(EXIT_USAGE)

    if sign_key is not None and output is None:
        console.print("[red]Error:[/red] --sign-key requires --output")
        raise typer.Exit(EXIT_USAGE)

    import os

    ai_cfg = None
    if deep_ai:
        prov = os.environ.get("SBOMFORGE_AI_PROVIDER", "")
        url = os.environ.get("SBOMFORGE_AI_URL", "")
        mdl = ai_model or os.environ.get("SBOMFORGE_AI_MODEL", "")
        if prov and url and mdl:
            ai_cfg = {"provider": prov, "base_url": url, "model": mdl, "api_key": os.environ.get("SBOMFORGE_AI_API_KEY", "")}
    storage = Storage(db_url) if (vulns or db_url) else None
    try:
        result = scan_project(
            path,
            config_path=config,
            deep=deep,
            deep_ai=bool(ai_cfg),
            ai_config=ai_cfg,
            check_vulns=vulns,
            offline=offline,
            fail_on=fail_on,
            storage=storage,
        )
    except Exception as exc:
        console.print(f"[red]Scan failed:[/red] {exc}")
        raise typer.Exit(EXIT_ERROR) from exc
    finally:
        if storage is not None:
            storage.close()

    try:
        if format == OutputFmt.CYCLONEDX:
            subfmt = "xml" if xml else "json"
            payload = emit_cyclonedx(result, output_format=subfmt, spec_version=spec_version)
            vreport = (
                validate_cyclonedx_xml(payload, spec_version=spec_version)
                if xml
                else validate_cyclonedx_json(payload, spec_version=spec_version)
            )
        else:
            subfmt = "tag-value" if tag_value else "json"
            payload = emit_spdx(result, output_format=subfmt)
            vreport = validate_spdx(payload, suffix=".spdx" if tag_value else ".spdx.json")
    except Exception as exc:
        console.print(f"[red]Emission failed:[/red] {exc}")
        raise typer.Exit(EXIT_VALIDATION_FAILED) from exc

    if not vreport.valid:
        console.print(f"[red]Schema validation failed ({vreport.format} {vreport.spec_version}):[/red]")
        for err in vreport.errors:
            console.print(f"  - {err}")
        raise typer.Exit(EXIT_VALIDATION_FAILED)

    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        raw = payload.encode("utf-8")
        output.write_bytes(raw)
        if sign_key is not None:
            sig_env = sign_sbom_bytes(raw, sign_key, artifact_name=output.name)
            output.with_suffix(output.suffix + ".sig.json").write_text(sig_env, encoding="utf-8")
    else:
        sys.stdout.write(payload)

    # Emit separate VDR/VEX document by default when --vulns is enabled (and path given or --vex-output set)
    vex_target = vex_output
    if vex_target is None and vulns and output is not None:
        vex_target = output.with_suffix(output.suffix + ".vex.json" if not xml else output.suffix + ".vex.xml")
    if vex_target is not None:
        vex_payload = emit_cyclonedx_vex(result, output_format="xml" if xml else "json", spec_version=spec_version)
        vex_target.parent.mkdir(parents=True, exist_ok=True)
        vex_target.write_text(vex_payload, encoding="utf-8")

    if report_html is not None:
        report_html.parent.mkdir(parents=True, exist_ok=True)
        report_html.write_text(emit_html(result), encoding="utf-8")

    if report_csv is not None:
        report_csv.parent.mkdir(parents=True, exist_ok=True)
        report_csv.write_text(emit_csv(result), encoding="utf-8")

    if report_sarif is not None:
        report_sarif.parent.mkdir(parents=True, exist_ok=True)
        report_sarif.write_text(emit_sarif(result), encoding="utf-8")

    console.print(
        f"[green]OK[/green] {len(result.components)} components | "
        f"{len(result.edges)} edges | "
        f"vulns={len(result.vulnerabilities.findings)} | "
        f"incomplete={result.metadata.incomplete} | "
        f"{result.metadata.duration_ms:.1f} ms | "
        f"validated {vreport.format} {vreport.spec_version}"
    )

    if result.policy.severity_violations:
        console.print(f"[red]Policy failed (severity threshold):[/red] {len(result.policy.severity_violations)} violation(s)")
        for v in result.policy.severity_violations[:10]:
            console.print(f"  - {v.component_name}: {v.detail}")
        raise typer.Exit(EXIT_VULN_THRESHOLD)
    if result.policy.license_violations:
        console.print(f"[red]Policy failed (license):[/red] {len(result.policy.license_violations)} violation(s)")
        for v in result.policy.license_violations[:10]:
            console.print(f"  - {v.component_name}: {v.detail}")
        raise typer.Exit(EXIT_LICENSE_POLICY)


@app.command()
def validate(
    file: Annotated[Path, typer.Argument(help="SBOM file (CycloneDX JSON/XML or SPDX JSON/tag-value).")],
) -> None:
    """Validate an SBOM file against its official specification schema."""
    if not file.is_file():
        console.print(f"[red]Error:[/red] file not found: {file}")
        raise typer.Exit(EXIT_USAGE)
    report = validate_sbom_file(file)
    if report.valid:
        console.print(f"[green]VALID[/green] {file.name} ({report.format} {report.spec_version})")
        raise typer.Exit(EXIT_OK)
    console.print(f"[red]INVALID[/red] {file.name} ({report.format} {report.spec_version})")
    for err in report.errors:
        console.print(f"  - {err}")
    raise typer.Exit(EXIT_VALIDATION_FAILED)


@app.command()
def report(
    path: Annotated[Path, typer.Argument(help="Directory to scan for summary report.")],
    format: Annotated[str, typer.Option("--format", "-f", help="html, csv, or sarif.")] = "html",
    output: Annotated[Path | None, typer.Option("--output", "-o", help="Output file path.")] = None,
    config: Annotated[Path | None, typer.Option("--config", "-c", help="Path to sbomforge.yaml.")] = None,
) -> None:
    """Generate a CSV, SARIF 2.1.0, or self-contained HTML summary report."""
    fmt = format.lower()
    if fmt not in {"html", "csv", "sarif"}:
        console.print("[red]Error:[/red] --format must be 'html', 'csv', or 'sarif'")
        raise typer.Exit(EXIT_USAGE)
    result = scan_project(path, config_path=config)
    content = emit_html(result) if fmt == "html" else (emit_sarif(result) if fmt == "sarif" else emit_csv(result))
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(content, encoding="utf-8")
    else:
        sys.stdout.write(content)

    table = Table(title="NTIA Minimum Elements")
    table.add_column("Element")
    table.add_column("Status")
    table.add_column("Coverage")
    if result.ntia:
        for el in result.ntia.elements:
            table.add_row(el.element, "PASS" if el.passed else "FAIL", f"{el.coverage_pct:.1f}%")
    console.print(table)


@app.command()
def diff(
    old_sbom: Annotated[Path, typer.Argument(help="Baseline SBOM file.")],
    new_sbom: Annotated[Path, typer.Argument(help="Target SBOM file.")],
    json_output: Annotated[bool, typer.Option("--json", help="Emit diff as JSON.")] = False,
) -> None:
    """Compare two SBOMs (CycloneDX or SPDX) for added, removed, upgraded, and downgraded components."""
    if not old_sbom.is_file() or not new_sbom.is_file():
        console.print("[red]Error:[/red] both SBOM files must exist.")
        raise typer.Exit(EXIT_USAGE)
    try:
        res = diff_sbom_contents(
            old_sbom.read_text(encoding="utf-8"),
            new_sbom.read_text(encoding="utf-8"),
            old_name=old_sbom.name,
            new_name=new_sbom.name,
        )
    except Exception as exc:
        console.print(f"[red]Diff failed:[/red] {exc}")
        raise typer.Exit(EXIT_ERROR) from exc

    if json_output:
        sys.stdout.write(res.model_dump_json(indent=2) + "\n")
        raise typer.Exit(EXIT_OK)

    console.print(
        f"Added: {len(res.added)} | Removed: {len(res.removed)} | "
        f"Upgraded: {len(res.upgraded)} | Downgraded: {len(res.downgraded)} | "
        f"Unchanged: {res.unchanged_count}"
    )
    for item in res.added:
        console.print(f"  [green]+[/green] {item.name}@{item.version or 'UNKNOWN'}")
    for item in res.removed:
        console.print(f"  [red]-[/red] {item.name}@{item.version or 'UNKNOWN'}")
    for ch in res.upgraded:
        console.print(f"  [cyan]↑[/cyan] {ch.name}: {ch.old_version} -> {ch.new_version}")
    for ch in res.downgraded:
        console.print(f"  [yellow]↓[/yellow] {ch.name}: {ch.old_version} -> {ch.new_version}")


@app.command("audit-url")
def audit_url(
    url: Annotated[str, typer.Argument(help="Public https:// URL to passively audit.")],
    browser: Annotated[bool, typer.Option("--browser/--no-browser", help="Use Playwright headless Chrome/Edge DevTools capture when available.")] = True,
    json_output: Annotated[bool, typer.Option("--json", help="Emit full JSON report to stdout.")] = False,
    html_report: Annotated[Path | None, typer.Option("--html-report", help="Write self-contained HTML report.")] = None,
) -> None:
    """Passively audit a public HTTPS URL (headers, cookies, CORS, HTML, optional Chrome DevTools)."""
    try:
        rep = run_passive_web_audit(url, use_browser=browser, deep_inspect=True, check_lib_vulns=True)
    except Exception as exc:
        console.print(f"[red]Audit failed:[/red] {exc}")
        raise typer.Exit(EXIT_ERROR) from exc

    if html_report is not None:
        html_report.parent.mkdir(parents=True, exist_ok=True)
        html_report.write_text(emit_web_audit_html(rep), encoding="utf-8")

    if json_output:
        sys.stdout.write(rep.model_dump_json(indent=2) + "\n")
        raise typer.Exit(EXIT_OK)

    grade_txt = f"{rep.insights.grade} ({rep.insights.score}/100)" if rep.insights else "n/a"
    console.print(
        f"[green]OK[/green] {rep.final_url} | HTTP {rep.status_code} | "
        f"grade={grade_txt} | "
        f"headers={rep.checks_passed}/{rep.checks_total} | "
        f"libs={len(rep.detected_libs)} | js_bundles={len(rep.js_bundles)} | "
        f"findings={len(rep.findings)} | "
        f"devtools={rep.browser_engine or 'off'}"
    )
    if rep.browser_note:
        console.print(f"  {rep.browser_note}")
    for f in rep.findings:
        console.print(f"  [{f.severity.value.upper()}] {f.rule_id}: {f.title}")


db_app = typer.Typer(help="Inspect and maintain the SQLite or PostgreSQL database.")
app.add_typer(db_app, name="db")


@db_app.command("status")
def db_status(
    db_url: Annotated[str | None, typer.Option("--db-url", help="SQLAlchemy DB URL (defaults to SBOMFORGE_DATABASE_URL / DATABASE_URL / SQLite).")] = None,
) -> None:
    """Check database connectivity, dialect, latency, and row counts."""
    storage = Storage(db_url)
    try:
        st = storage.stats()
    finally:
        storage.close()
    if not st["ok"]:
        console.print(f"[red]DB ERROR[/red] {st['dialect']} ({st['target']}): {st['error']}")
        raise typer.Exit(EXIT_ERROR)
    console.print(
        f"[green]OK[/green] dialect={st['dialect']} | target={st['target']} | "
        f"latency={st['latency_ms']} ms | "
        f"scans={st['scans_count']} (completed={st['scans_completed']}, failed={st['scans_failed']}) | "
        f"osv_cache={st['osv_cache_count']}"
    )


@db_app.command("init")
def db_init(
    db_url: Annotated[str | None, typer.Option("--db-url", help="SQLAlchemy DB URL to initialize schema on.")] = None,
) -> None:
    """Create database tables and indexes if missing."""
    storage = Storage(db_url)
    try:
        storage.ensure_schema()
        ok, latency_ms, err = storage.ping()
        target = storage.redacted_url
        dialect = storage.dialect_name
    finally:
        storage.close()
    if not ok:
        console.print(f"[red]DB INIT FAILED[/red] {dialect} ({target}): {err}")
        raise typer.Exit(EXIT_ERROR)
    console.print(f"[green]READY[/green] schema ensured on {dialect} ({target}, {latency_ms} ms)")


@db_app.command("clear-cache")
def db_clear_cache(
    db_url: Annotated[str | None, typer.Option("--db-url", help="SQLAlchemy DB URL.")] = None,
    expired_only: Annotated[bool, typer.Option("--expired-only", help="Delete only entries older than --max-age-sec.")] = False,
    max_age_sec: Annotated[int, typer.Option("--max-age-sec", help="TTL cutoff when using --expired-only.")] = 86_400,
) -> None:
    """Clear cached OSV.dev advisory rows from SQLite/PostgreSQL."""
    storage = Storage(db_url)
    try:
        deleted = storage.clear_osv_cache(expired_only=expired_only, max_age_sec=max_age_sec)
        dialect = storage.dialect_name
    finally:
        storage.close()
    scope = f"expired (>{max_age_sec}s)" if expired_only else "all"
    console.print(f"[green]OK[/green] cleared {deleted} {scope} OSV cache row(s) on {dialect}")


@app.command()
def serve(
    host: Annotated[str, typer.Option("--host", help="Bind address.")] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port", help="Port to listen on.")] = 8000,
) -> None:
    """Start the SBOMForge REST API server."""
    import uvicorn

    uvicorn.run("sbomforge_api.main:app", host=host, port=port, reload=False)


if __name__ == "__main__":
    app()
