import { useState } from 'react';
import { CopyButton } from '../components/CopyButton';

const CLI_EXAMPLES = `# CycloneDX 1.7 JSON with OSV check and separate VDR/VEX
sbomforge scan . --format cyclonedx --output sbom.cdx.json --vulns --fail-on high

# CycloneDX 1.6 XML for older consumers
sbomforge scan . --format cyclonedx --spec-version 1.6 --xml --output sbom.cdx.xml

# SPDX 2.3 JSON and tag-value
sbomforge scan . --format spdx --output sbom.spdx.json
sbomforge scan . --format spdx --tag-value --output sbom.spdx

# Detached Ed25519 signature + validate, diff, reports, SARIF, passive URL audit, REST server
sbomforge scan . --format cyclonedx --output sbom.cdx.json --sign-key priv.pem
sbomforge validate sbom.cdx.json
sbomforge diff old.cdx.json new.spdx.json
sbomforge report . --format sarif --output sbomforge.sarif.json
sbomforge audit-url https://example.com --browser --html-report audit.html
sbomforge serve --host 127.0.0.1 --port 8000`;

const ACTION_SNIPPET = `- uses: priyanrajj-hub/dbms-sih-pranesh-new/action@<FULL_40_CHAR_COMMIT_SHA>
  with:
    path: "."
    format: "cyclonedx"
    spec-version: "1.7"
    vulns: "true"
    fail-on: "high"`;

const GITLAB_SNIPPET = `sbomforge_scan:
  stage: sbom
  image: python:3.13.7-slim
  before_script:
    - pip install --no-cache-dir "./core" "./cli"
  script:
    - |
      set -eu
      GATE_RC=0; SPDX_RC=0
      sbomforge scan . --format cyclonedx --spec-version 1.7 --output sbom.cdx.json --vex-output sbom.vex.json --vulns --fail-on high || GATE_RC=$?
      sbomforge scan . --format spdx --output sbom.spdx.json || SPDX_RC=$?
      [ -f sbom.cdx.json ] && sbomforge validate sbom.cdx.json
      [ -f sbom.spdx.json ] && sbomforge validate sbom.spdx.json
      [ "$GATE_RC" -ne 0 ] && exit "$GATE_RC"
      exit "$SPDX_RC"
  artifacts:
    when: always
    paths: [sbom.cdx.json, sbom.vex.json, sbom.spdx.json]`;

const JENKINS_SNIPPET = `pipeline {
  agent { docker { image 'python:3.13.7-slim' } }
  stages {
    stage('Scan & Policy Gate') {
      steps {
        sh '''
          set -eu
          python -m pip install --no-cache-dir "./core" "./cli"
          GATE_RC=0; SPDX_RC=0
          sbomforge scan . --format cyclonedx --spec-version 1.7 --output sbom.cdx.json --vex-output sbom.vex.json --vulns --fail-on high || GATE_RC=$?
          sbomforge scan . --format spdx --output sbom.spdx.json || SPDX_RC=$?
          [ -f sbom.cdx.json ] && sbomforge validate sbom.cdx.json
          [ -f sbom.spdx.json ] && sbomforge validate sbom.spdx.json
          [ "$GATE_RC" -ne 0 ] && exit "$GATE_RC"
          exit "$SPDX_RC"
        '''
      }
    }
  }
  post { always { archiveArtifacts 'sbom.cdx.json, sbom.vex.json, sbom.spdx.json' } }
}`;

const CI_TABS = {
  github: { label: 'GitHub Actions', title: '.github/workflows/sbom.yml', code: ACTION_SNIPPET },
  gitlab: { label: 'GitLab CI', title: '.gitlab-ci.yml', code: GITLAB_SNIPPET },
  jenkins: { label: 'Jenkins', title: 'Jenkinsfile', code: JENKINS_SNIPPET },
} as const;

const YAML_SNIPPET = `organization: "Acme Corp"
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
    - "AGPL-3.0-only"`;

const ENDPOINTS = [
  { method: 'POST', path: '/api/v1/scans', desc: 'Start scan from multipart zip upload or public https git_url' },
  { method: 'GET', path: '/api/v1/scans', desc: 'List persisted scans' },
  { method: 'GET', path: '/api/v1/scans/{id}', desc: 'Full ScanResult JSON with evidence and NTIA check' },
  { method: 'DELETE', path: '/api/v1/scans/{id}', desc: 'Delete a persisted scan and its stored artifacts' },
  { method: 'GET', path: '/api/v1/scans/{id}/events', desc: 'SSE live scan progress stream' },
  { method: 'GET', path: '/api/v1/scans/{id}/sbom?format=...', desc: 'cyclonedx-json, cyclonedx-xml, cyclonedx-1.6-json, spdx-json, spdx-tv, vex-json, sarif, disclosure-md, csv, html' },
  { method: 'GET', path: '/api/v1/scans/{id}/vulnerabilities', desc: 'Tri-state vulnerability report with CISA KEV & EPSS enrichment' },
  { method: 'GET', path: '/api/v1/scans/{id}/security', desc: 'Multi-language SAST, taint, API auth, deployment, leak, bug, secret & IaC findings' },
  { method: 'GET', path: '/api/v1/scans/{id}/intel', desc: 'Discovered Vercel/Netlify/Firebase/Fly/Render configs, live URLs & exposed sensitive files' },
  { method: 'POST', path: '/api/v1/scans/{id}/ai-triage', desc: 'Grounded open-source AI triage (Ollama / OpenAI-compat) with rule fallback' },
  { method: 'POST', path: '/api/v1/scans/{id}/ai-consensus', desc: 'Sequential multi-model consensus council across 2–3 local open-weight models' },
  { method: 'POST', path: '/api/v1/scans/{id}/ai-chat', desc: 'Grounded defensive security copilot chat over redacted scan dossier' },
  { method: 'POST', path: '/api/v1/scans/{id}/ai-patch', desc: 'Targeted defensive patch & verification checklist for a single finding' },
  { method: 'GET', path: '/api/v1/ai/models', desc: 'Reachable models on server-configured Ollama endpoint' },
  { method: 'GET', path: '/api/v1/ai/catalog', desc: 'Live local model metadata, recommended security models, presets & tool status' },
  { method: 'POST', path: '/api/v1/web-audit', desc: 'SSRF-guarded passive HTTPS/HTML audit + optional Chrome DevTools capture' },
  { method: 'POST', path: '/api/v1/full-review', desc: 'Unified URL -> GitHub repo auto-link -> DevTools/Lighthouse/network -> Cisco/open-weight AI logic review' },
  { method: 'POST', path: '/api/v1/full-review/bounty-triage', desc: 'Weighted open-weight bug-bounty triage, noise filter, safe-harbor check & Markdown draft' },
  { method: 'POST', path: '/api/v1/code-audit', desc: 'Static multi-language code & syntax error finder with line-numbered code excerpts & fix patches' },
  { method: 'POST', path: '/api/v1/lighthouse/import', desc: 'Import real Chrome DevTools Lighthouse JSON (incl. logged-in pages) into scores, vitals & findings' },
  { method: 'POST', path: '/api/v1/web-audit/ai-chat', desc: 'Grounded defensive copilot Q&A over web audit report dossier' },
  { method: 'POST', path: '/api/v1/diff', desc: 'Compare two scan IDs (JSON) or two uploaded SBOM files' },
  { method: 'GET', path: '/api/v1/db/stats', desc: 'Active DB dialect, masked target, ping latency, scan & OSV cache row counts' },
  { method: 'POST', path: '/api/v1/db/osv-cache/clear', desc: 'Clear all or expired-only (?expired_only=true) cached OSV advisory rows' },
  { method: 'GET', path: '/health · /api/v1/health', desc: 'Unauthenticated liveness, DB, AI, and browser engine status' },
];

const EXIT_CODES = [
  ['0', 'Success — valid SBOM, policy passed'],
  ['1', 'Runtime or I/O error'],
  ['2', 'Invalid CLI arguments or config'],
  ['3', 'Official schema validation failure'],
  ['4', 'Vulnerability severity threshold exceeded (--fail-on)'],
  ['5', 'SPDX licence allow/deny policy violation'],
];

function CodeBlock({ title, code }: { title: string; code: string }) {
  return (
    <div className="overflow-hidden rounded-[6px] border border-[var(--border-strong)] bg-[var(--code-bg)] text-[var(--code-ink)]">
      <div className="flex items-center justify-between border-b border-white/10 px-3.5 py-2">
        <span className="font-mono text-[11px] text-white/60">{title}</span>
        <CopyButton
          text={code}
          label="Copy"
          className="!border-white/15 !bg-white/5 !text-white/80 hover:!border-white/30 hover:!text-white"
        />
      </div>
      <pre className="overflow-x-auto p-4 text-[12px] leading-[1.6]">{code}</pre>
    </div>
  );
}

export function DocsPage() {
  const [ciTab, setCiTab] = useState<keyof typeof CI_TABS>('github');
  const activeCi = CI_TABS[ciTab];

  return (
    <div className="max-w-4xl space-y-10">
      <div className="border-b border-[var(--border)] pb-4">
        <h1 className="text-2xl font-semibold tracking-tight">Documentation</h1>
        <p className="mt-1 text-[13px] text-[var(--ink-secondary)]">
          CLI reference, exit codes, versioned REST API, and CI integration for SIH1449 (<code className="font-mono">SAH/2023/S-3/0004</code>).
        </p>
      </div>

      <section className="space-y-4">
        <h2 className="text-[15px] font-semibold tracking-tight">CLI usage</h2>
        <CodeBlock title="shell" code={CLI_EXAMPLES} />
        <div className="panel overflow-hidden rounded-[6px]">
          <table className="min-w-full divide-y divide-[var(--border)] text-left text-xs">
            <thead className="bg-[var(--surface-subtle)] font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">
              <tr>
                <th className="w-24 px-4 py-2.5 font-medium">Exit code</th>
                <th className="px-4 py-2.5 font-medium">Meaning</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border)]">
              {EXIT_CODES.map(([code, desc]) => (
                <tr key={code}>
                  <td className="tabular px-4 py-2 font-mono font-medium">{code}</td>
                  <td className="px-4 py-2 text-[var(--ink-secondary)]">{desc}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="space-y-3">
        <div className="space-y-1">
          <h2 className="text-[15px] font-semibold tracking-tight">REST API (v1)</h2>
          <p className="text-xs text-[var(--ink-secondary)]">
            When <code className="font-mono">SBOMFORGE_AUTH_REQUIRED=true</code>, every route except <code className="font-mono">/health</code> requires header <code className="font-mono">X-API-Key</code>; public web mode (<code className="font-mono">false</code>) disables the key prompt while keeping rate limits and upload/SSRF guards. Interactive OpenAPI docs are served at <code className="font-mono">/api/docs</code> (spec at <code className="font-mono">/api/v1/openapi.json</code>).
          </p>
        </div>
        <div className="panel overflow-x-auto rounded-[6px]">
          <table className="min-w-full divide-y divide-[var(--border)] text-left text-xs">
            <thead className="bg-[var(--surface-subtle)] font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">
              <tr>
                <th className="w-20 px-4 py-2.5 font-medium">Method</th>
                <th className="px-3 py-2.5 font-medium">Endpoint</th>
                <th className="px-4 py-2.5 font-medium">Description</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border)]">
              {ENDPOINTS.map((ep) => (
                <tr key={`${ep.method}-${ep.path}`}>
                  <td className="px-4 py-2.5">
                    <span
                      className="inline-block rounded-[3px] border px-1.5 py-0.5 font-mono text-[10px] font-medium"
                      style={
                        ep.method === 'DELETE'
                          ? { borderColor: 'var(--danger-border)', backgroundColor: 'var(--danger-soft)', color: 'var(--danger)' }
                          : ep.method === 'POST'
                            ? { borderColor: 'var(--warn-border)', backgroundColor: 'var(--warn-soft)', color: 'var(--warn)' }
                            : { borderColor: 'var(--ok-border)', backgroundColor: 'var(--ok-soft)', color: 'var(--ok)' }
                      }
                    >
                      {ep.method}
                    </span>
                  </td>
                  <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11px] text-[var(--ink)]">{ep.path}</td>
                  <td className="px-4 py-2.5 text-[var(--ink-secondary)]">{ep.desc}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-[15px] font-semibold tracking-tight">CI integration</h2>
          <div className="flex items-center gap-1 font-mono text-[11px]" role="tablist" aria-label="CI platform snippets">
            {(Object.keys(CI_TABS) as Array<keyof typeof CI_TABS>).map((key) => (
              <button
                key={key}
                type="button"
                role="tab"
                aria-selected={ciTab === key}
                onClick={() => setCiTab(key)}
                className={`rounded-[4px] border px-2.5 py-1 transition-colors ${
                  ciTab === key
                    ? 'border-[var(--ink)] bg-[var(--surface)] text-[var(--ink)]'
                    : 'border-transparent text-[var(--ink-muted)] hover:text-[var(--ink)]'
                }`}
              >
                {CI_TABS[key].label}
              </button>
            ))}
          </div>
        </div>
        <CodeBlock title={activeCi.title} code={activeCi.code} />
        <CodeBlock title="sbomforge.yaml" code={YAML_SNIPPET} />
      </section>

      <section className="space-y-3">
        <h2 className="text-[15px] font-semibold tracking-tight">Signing &amp; parser provenance</h2>
        <div className="panel space-y-2 rounded-[6px] p-4 text-xs leading-relaxed text-[var(--ink-secondary)]">
          <p>
            <strong className="text-[var(--ink)]">Problem statement:</strong> NTRO SIH1449 (<code className="font-mono text-[var(--ink)]">SAH/2023/S-3/0004</code>, Smart Automation).
          </p>
          <p>
            <strong className="text-[var(--ink)]">Detached Ed25519 signing:</strong> Pass <code className="font-mono text-[var(--ink)]">--sign-key priv.pem</code> alongside <code className="font-mono text-[var(--ink)]">--output</code> to sign emitted UTF-8 SBOM bytes with Ed25519 for integrity verification downstream.
          </p>
          <p>
            <strong className="text-[var(--ink)]">Syft &amp; Trivy note:</strong> Zero Syft runtime dependency — all nine ecosystems use custom built-in parsers (Syft is referenced strictly as an external comparison baseline in <code className="font-mono text-[var(--ink)]">docs/BENCHMARK.md</code>). Zero Trivy or <code className="font-mono text-[var(--ink)]">trivy-action</code> usage anywhere in the codebase or CI templates (<code className="font-mono text-[var(--ink)]">CVE-2026-33634</code>, March 2026).
          </p>
        </div>
      </section>
    </div>
  );
}
