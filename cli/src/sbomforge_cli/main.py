"""Typer command-line interface for SBOMForge."""

from __future__ import annotations

import json
import sys
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from sbomforge_core.emit.cyclonedx import emit_cyclonedx, emit_cyclonedx_vex
from sbomforge_core.emit.reports import emit_csv, emit_html
from sbomforge_core.emit.spdx import emit_spdx
from sbomforge_core.models import Severity
from sbomforge_core.scanner import scan_project
from sbomforge_core.validate import (
    validate_cyclonedx_json,
    validate_cyclonedx_xml,
    validate_sbom_file,
    validate_spdx,
)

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
    vulns: Annotated[bool, typer.Option("--vulns", help="Check third-party PURLs against OSV.dev (Phase 3).")] = False,
    offline: Annotated[bool, typer.Option("--offline", help="Disable outbound network calls.")] = False,
    deep: Annotated[bool, typer.Option("--deep", help="Run sandboxed native resolvers (opt-in, Phase 3).")] = False,
    fail_on: Annotated[Severity | None, typer.Option("--fail-on", help="Exit 4 if findings meet or exceed severity.")] = None,
    vex_output: Annotated[Path | None, typer.Option("--vex-output", help="Separate CycloneDX VDR/VEX output path.")] = None,
    config: Annotated[Path | None, typer.Option("--config", "-c", help="Path to sbomforge.yaml.")] = None,
    report_html: Annotated[Path | None, typer.Option("--html-report", help="Write HTML summary report.")] = None,
    report_csv: Annotated[Path | None, typer.Option("--csv-report", help="Write CSV summary report.")] = None,
) -> None:
    """Scan a software repository and emit a validated CycloneDX or SPDX SBOM."""
    if not path.exists() or not path.is_dir():
        console.print(f"[red]Error:[/red] scan path is not a directory: {path}")
        raise typer.Exit(EXIT_USAGE)

    if format == OutputFmt.CYCLONEDX and spec_version not in {"1.7", "1.6"}:
        console.print(f"[red]Error:[/red] --spec-version must be 1.7 or 1.6 (got {spec_version})")
        raise typer.Exit(EXIT_USAGE)

    try:
        result = scan_project(path, config_path=config, deep=deep)
    except Exception as exc:
        console.print(f"[red]Scan failed:[/red] {exc}")
        raise typer.Exit(EXIT_ERROR) from exc

    if vulns or offline:
        result.vulnerabilities.offline = offline
        if vulns:
            console.print("[yellow]Note:[/yellow] OSV vulnerability lookup is scheduled for Phase 3; marking components not_checked.")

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
        output.write_text(payload, encoding="utf-8")
    else:
        sys.stdout.write(payload)

    if vex_output is not None:
        vex_payload = emit_cyclonedx_vex(result, output_format="xml" if xml else "json", spec_version=spec_version)
        vex_output.parent.mkdir(parents=True, exist_ok=True)
        vex_output.write_text(vex_payload, encoding="utf-8")

    if report_html is not None:
        report_html.parent.mkdir(parents=True, exist_ok=True)
        report_html.write_text(emit_html(result), encoding="utf-8")

    if report_csv is not None:
        report_csv.parent.mkdir(parents=True, exist_ok=True)
        report_csv.write_text(emit_csv(result), encoding="utf-8")

    console.print(
        f"[green]OK[/green] {len(result.components)} components | "
        f"{len(result.edges)} edges | "
        f"incomplete={result.metadata.incomplete} | "
        f"{result.metadata.duration_ms:.1f} ms | "
        f"validated {vreport.format} {vreport.spec_version}"
    )
    if fail_on is not None and not result.policy.passed:
        raise typer.Exit(EXIT_VULN_THRESHOLD)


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
    format: Annotated[str, typer.Option("--format", "-f", help="html or csv.")] = "html",
    output: Annotated[Path | None, typer.Option("--output", "-o", help="Output file path.")] = None,
    config: Annotated[Path | None, typer.Option("--config", "-c", help="Path to sbomforge.yaml.")] = None,
) -> None:
    """Generate a CSV or self-contained HTML summary report."""
    fmt = format.lower()
    if fmt not in {"html", "csv"}:
        console.print("[red]Error:[/red] --format must be 'html' or 'csv'")
        raise typer.Exit(EXIT_USAGE)
    result = scan_project(path, config_path=config)
    content = emit_html(result) if fmt == "html" else emit_csv(result)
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
) -> None:
    """Compare two SBOMs (added, removed, upgraded). Full engine lands in Phase 3."""
    if not old_sbom.is_file() or not new_sbom.is_file():
        console.print("[red]Error:[/red] both SBOM files must exist.")
        raise typer.Exit(EXIT_USAGE)
    # Minimal honest notice until Phase 3 implements full cross-format diff
    console.print(json.dumps({"status": "pending_phase_3", "old": str(old_sbom), "new": str(new_sbom)}))
    raise typer.Exit(EXIT_ERROR)


@app.command()
def serve(
    host: Annotated[str, typer.Option("--host", help="Bind address.")] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port", help="Port to listen on.")] = 8000,
) -> None:
    """Start the SBOMForge REST API server (implemented in Phase 4)."""
    try:
        import uvicorn

        uvicorn.run("sbomforge_api.main:app", host=host, port=port, reload=False)
    except ModuleNotFoundError as exc:
        console.print(f"[red]API module not ready yet (Phase 4):[/red] {exc}")
        raise typer.Exit(EXIT_ERROR) from exc


if __name__ == "__main__":
    app()
