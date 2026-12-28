"""CSV and self-contained HTML summary report emitters (zero external network assets)."""

from __future__ import annotations

import csv
import html
import io

from sbomforge_core.models import ScanResult, VulnStatus


def emit_csv(scan: ScanResult) -> str:
    """Emit a flat CSV inventory including evidence, confidence, licence, and vuln status."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "name",
        "namespace",
        "version",
        "ecosystem",
        "origin",
        "scope",
        "direct",
        "purl",
        "licenses",
        "supplier",
        "confidence",
        "incomplete",
        "vuln_status",
        "vuln_count",
        "evidence",
    ])
    findings_by_key: dict[str, int] = {}
    for f in scan.vulnerabilities.findings:
        findings_by_key[f.component_key] = findings_by_key.get(f.component_key, 0) + 1

    for comp in scan.components:
        vstatus = scan.vulnerabilities.component_status.get(
            comp.key,
            VulnStatus.NOT_CHECKED,
        )
        ev_str = "; ".join(
            f"{e.method}:{e.file}" + (f":{e.line}" if e.line else "")
            for e in comp.evidence
        )
        writer.writerow([
            comp.name,
            comp.namespace or "",
            comp.version or "",
            comp.ecosystem,
            comp.origin.value,
            comp.scope.value,
            "" if comp.is_direct is None else str(comp.is_direct).lower(),
            comp.purl or "",
            " | ".join(comp.licenses) if comp.licenses else "NOASSERTION",
            comp.supplier or "NOASSERTION",
            comp.confidence.value,
            str(comp.incomplete).lower(),
            vstatus.value,
            findings_by_key.get(comp.key, 0),
            ev_str,
        ])
    return buf.getvalue()


def emit_html(scan: ScanResult) -> str:
    """Emit a self-contained HTML summary report with zero CDN or external fetches."""
    esc = html.escape
    total = len(scan.components)
    first_party = sum(1 for c in scan.components if c.origin.value == "first_party")
    vendored = sum(1 for c in scan.components if c.origin.value == "vendored")
    vuln_count = len(scan.vulnerabilities.findings)
    ntia_label = "Not evaluated"
    if scan.ntia is not None:
        ntia_label = "PASS" if scan.ntia.passed else "FAIL"

    findings_by_key: dict[str, list[str]] = {}
    for f in scan.vulnerabilities.findings:
        findings_by_key.setdefault(f.component_key, []).append(f"{f.id} ({f.severity.value})")

    rows_html: list[str] = []
    for c in scan.components:
        lic = esc(" | ".join(c.licenses)) if c.licenses else "NOASSERTION"
        vlist = findings_by_key.get(c.key, [])
        if vlist:
            vcell = esc(", ".join(vlist))
        else:
            st = scan.vulnerabilities.component_status.get(c.key, VulnStatus.NOT_CHECKED)
            vcell = esc(st.value.replace("_", " "))
        ev = esc("; ".join(f"{e.method}:{e.file}" for e in c.evidence[:3]))
        rows_html.append(
            "<tr>"
            f"<td>{esc(f'{c.namespace}/{c.name}' if c.namespace else c.name)}</td>"
            f"<td>{esc(c.version or 'NOASSERTION')}</td>"
            f"<td>{esc(c.ecosystem)}</td>"
            f"<td>{esc(c.origin.value)}</td>"
            f"<td>{esc(c.scope.value)}</td>"
            f"<td>{lic}</td>"
            f"<td>{esc(c.confidence.value)}</td>"
            f"<td>{vcell}</td>"
            f"<td class='ev'>{ev}</td>"
            "</tr>"
        )

    ntia_rows = ""
    if scan.ntia is not None:
        ntia_items = [
            f"<tr><td>{esc(el.element)}</td>"
            f"<td class='{'pass' if el.passed else 'fail'}'>{'PASS' if el.passed else 'FAIL'}</td>"
            f"<td>{el.coverage_pct:.1f}%</td>"
            f"<td>{esc(el.detail)}</td></tr>"
            for el in scan.ntia.elements
        ]
        ntia_rows = (
            "<h2>NTIA Minimum Elements</h2>"
            "<table><thead><tr><th>Element</th><th>Status</th><th>Coverage</th><th>Detail</th></tr></thead>"
            f"<tbody>{''.join(ntia_items)}</tbody></table>"
        )

    issues_html = ""
    if scan.metadata.completeness_issues:
        items = "".join(
            f"<li><strong>{esc(i.file)}</strong> ({esc(i.ecosystem)}): {esc(i.reason)}</li>"
            for i in scan.metadata.completeness_issues
        )
        issues_html = f"<h2>Completeness Issues</h2><ul>{items}</ul>"

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>SBOMForge Report — {esc(scan.metadata.root_name)}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; margin: 24px; color: #0f172a; background: #f8fafc; }}
  h1 {{ margin-bottom: 4px; }}
  .meta {{ color: #475569; font-size: 0.9rem; margin-bottom: 20px; }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 24px; }}
  .card {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px; }}
  .card .label {{ font-size: 0.75rem; text-transform: uppercase; color: #64748b; letter-spacing: 0.04em; }}
  .card .val {{ font-size: 1.5rem; font-weight: 700; margin-top: 4px; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e2e8f0; margin-bottom: 24px; font-size: 0.85rem; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }}
  th {{ background: #f1f5f9; font-weight: 600; }}
  .ev {{ font-family: ui-monospace, monospace; font-size: 0.78rem; color: #334155; }}
  .pass {{ color: #15803d; font-weight: 600; }}
  .fail {{ color: #b91c1c; font-weight: 600; }}
</style>
</head>
<body>
  <h1>SBOMForge Report: {esc(scan.metadata.root_name)}</h1>
  <div class="meta">
    Generated {esc(scan.metadata.timestamp)} by {esc(scan.metadata.tool_name)} {esc(scan.metadata.tool_version)} |
    Ecosystems: {esc(", ".join(scan.metadata.ecosystems_detected) or "none")} |
    Incomplete: {esc(str(scan.metadata.incomplete).lower())} |
    Scan time: {scan.metadata.duration_ms:.1f} ms
  </div>
  <div class="cards">
    <div class="card"><div class="label">Components</div><div class="val">{total}</div></div>
    <div class="card"><div class="label">First-Party</div><div class="val">{first_party}</div></div>
    <div class="card"><div class="label">Vendored</div><div class="val">{vendored}</div></div>
    <div class="card"><div class="label">Vulnerabilities</div><div class="val">{vuln_count}</div></div>
    <div class="card"><div class="label">NTIA Check</div><div class="val">{esc(ntia_label)}</div></div>
  </div>
  {ntia_rows}
  {issues_html}
  <h2>Components ({total})</h2>
  <table>
    <thead>
      <tr><th>Component</th><th>Version</th><th>Ecosystem</th><th>Origin</th><th>Scope</th><th>Licence</th><th>Confidence</th><th>Vulnerabilities</th><th>Evidence</th></tr>
    </thead>
    <tbody>{''.join(rows_html)}</tbody>
  </table>
</body>
</html>
"""
