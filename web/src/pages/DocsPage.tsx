export function DocsPage() {
  return (
    <div className="mx-auto max-w-4xl space-y-8">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Documentation</h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          CLI usage, stable exit codes, versioned REST API endpoints, and CI/CD integration snippets.
        </p>
      </div>

      <section className="space-y-3 rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <h2 className="text-lg font-semibold">CLI Usage</h2>
        <pre className="overflow-x-auto rounded-lg bg-slate-950 p-4 text-xs text-slate-100">{`# Generate validated CycloneDX 1.7 JSON (with OSV check & separate VEX)
sbomforge scan . --format cyclonedx --output sbom.cdx.json --vulns --fail-on high

# CycloneDX 1.6 for older consumers + XML
sbomforge scan . --format cyclonedx --spec-version 1.6 --xml --output sbom.cdx.xml

# SPDX 2.3 JSON and tag-value
sbomforge scan . --format spdx --output sbom.spdx.json
sbomforge scan . --format spdx --tag-value --output sbom.spdx

# Validate, diff, HTML/CSV reports, and REST server
sbomforge validate sbom.cdx.json
sbomforge diff old.cdx.json new.spdx.json
sbomforge report . --format html --output report.html
sbomforge serve --host 0.0.0.0 --port 8000`}</pre>
        <div className="overflow-x-auto pt-2">
          <table className="min-w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800">
                <th className="py-2 font-semibold">Exit Code</th>
                <th className="py-2 font-semibold">Meaning</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800 font-mono">
              <tr><td className="py-1.5">0</td><td className="font-sans">Success — valid SBOM, policy passed</td></tr>
              <tr><td className="py-1.5">1</td><td className="font-sans">Runtime / I/O error</td></tr>
              <tr><td className="py-1.5">2</td><td className="font-sans">Invalid CLI arguments or config</td></tr>
              <tr><td className="py-1.5">3</td><td className="font-sans">Official schema validation failure</td></tr>
              <tr><td className="py-1.5">4</td><td className="font-sans">Vulnerability severity threshold exceeded (--fail-on)</td></tr>
              <tr><td className="py-1.5">5</td><td className="font-sans">SPDX licence allow/deny policy violation</td></tr>
            </tbody>
          </table>
        </div>
      </section>

      <section className="space-y-3 rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <h2 className="text-lg font-semibold">REST API (v1)</h2>
        <p className="text-xs text-slate-600 dark:text-slate-400">
          All endpoints except <code>/health</code> require header <code>X-API-Key</code>. Interactive OpenAPI docs are served by the API at <code>/api/docs</code> (spec at <code>/api/v1/openapi.json</code>).
        </p>
        <ul className="space-y-1.5 font-mono text-xs text-slate-700 dark:text-slate-300">
          <li>POST   /api/v1/scans               (zip upload or public https git_url)</li>
          <li>GET    /api/v1/scans               (list persisted scans)</li>
          <li>GET    /api/v1/scans/&#123;id&#125;          (full ScanResult JSON + evidence + NTIA)</li>
          <li>GET    /api/v1/scans/&#123;id&#125;/events   (SSE live scan progress)</li>
          <li>GET    /api/v1/scans/&#123;id&#125;/sbom?format=cyclonedx-json|cyclonedx-xml|cyclonedx-1.6-json|spdx-json|spdx-tv|vex-json|csv|html</li>
          <li>GET    /api/v1/scans/&#123;id&#125;/vulnerabilities</li>
          <li>POST   /api/v1/diff                (scan IDs JSON or multipart files)</li>
          <li>GET    /health  &amp;  /api/v1/health</li>
        </ul>
      </section>

      <section className="space-y-3 rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <h2 className="text-lg font-semibold">GitHub Composite Action (SHA-pinned)</h2>
        <pre className="overflow-x-auto rounded-lg bg-slate-950 p-4 text-xs text-slate-100">{`- uses: priyanrajj-hub/dbms-sih-pranesh-new/action@<FULL_40_CHAR_COMMIT_SHA>
  with:
    path: "."
    format: "cyclonedx"
    spec-version: "1.7"
    vulns: "true"
    fail-on: "high"`}</pre>
        <h3 className="pt-2 text-sm font-semibold">sbomforge.yaml</h3>
        <pre className="overflow-x-auto rounded-lg bg-slate-950 p-4 text-xs text-slate-100">{`organization: "Acme Corp"
supplier: "Acme Corp"
internal_namespaces:
  - "acme-"
  - "@acme/"
internal_registries:
  - "pypi.acme.internal"
policy:
  fail_on_severity: high
  license_deny:
    - "GPL-3.0-only"
    - "AGPL-3.0-only"`}</pre>
      </section>
    </div>
  );
}
