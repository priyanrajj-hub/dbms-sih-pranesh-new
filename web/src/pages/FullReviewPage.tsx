import { useEffect, useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { AlertCircle, ArrowUpRight, Cpu, Download, Gauge, GitBranch, Globe, Loader2, Network, ShieldCheck, Upload } from 'lucide-react';
import {
  fetchAiCatalog,
  fetchHealth,
  importLighthouseJson,
  runBountyTriage,
  runFullReview,
  runWebAudit,
  type AiCatalogResponse,
  type BountyTriageReport,
  type CodeAuditReport,
  type FullReviewReport,
  type HealthResponse,
  type LighthouseImportResult,
} from '../api';
import { CodeInspectorPanel, RepoCodeFindingsSection } from '../components/CodeAuditPanel';
import { CopyButton } from '../components/CopyButton';
import { UnifiedReportPanel } from '../components/UnifiedReportPanel';
import { WebAuditPanel } from '../components/WebAuditPanel';

function scoreTone(score: number): string {
  if (score >= 90) return 'var(--ok)';
  if (score >= 70) return 'var(--warn)';
  return 'var(--danger)';
}

function prioTone(prio: string): { color: string; bg: string; border: string } {
  if (prio === 'P0') return { color: '#ffffff', bg: '#991b1b', border: '#991b1b' };
  if (prio === 'P1') return { color: '#ffffff', bg: '#c2410c', border: '#c2410c' };
  if (prio === 'P2') return { color: 'var(--warn)', bg: 'var(--warn-soft)', border: 'var(--warn-border)' };
  return { color: 'var(--accent)', bg: 'var(--accent-soft)', border: 'var(--border-strong)' };
}

const SEVERITY_META: Array<{ key: string; label: string; color: string; bg: string; border: string }> = [
  { key: 'most_critical', label: 'Most Critical', color: '#ffffff', bg: '#7f1d1d', border: '#991b1b' },
  { key: 'critical', label: 'Critical', color: '#fecaca', bg: '#991b1b', border: '#b91c1c' },
  { key: 'high', label: 'High', color: '#fed7aa', bg: '#9a3412', border: '#c2410c' },
  { key: 'medium', label: 'Medium', color: 'var(--warn)', bg: 'var(--warn-soft)', border: 'var(--warn-border)' },
  { key: 'low', label: 'Low', color: 'var(--accent)', bg: 'var(--accent-soft)', border: 'var(--border-strong)' },
  { key: 'info', label: 'Info / Noise', color: 'var(--ink-muted)', bg: 'var(--surface-subtle)', border: 'var(--border)' },
];

function sevMeta(key: string) {
  return SEVERITY_META.find((m) => m.key === key) || SEVERITY_META[5];
}

function preTriageSeverityCounts(report: FullReviewReport): Record<string, number> {
  const counts: Record<string, number> = {
    most_critical: 0,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  const confirmedLive = (report.applicability?.items || []).filter((it) => it.status === 'confirmed_live');
  const livePkgKeys = confirmedLive.map((it) => `${it.package}@${it.version || ''}`.toLowerCase()).filter((k) => k !== '@');
  for (const p of report.action_plan) {
    const tLow = p.title.toLowerCase();
    if (tLow.startsWith('live vulnerable script library:') && livePkgKeys.some((pk) => tLow.includes(pk))) {
      continue;
    }
    const low = `${p.title} ${p.layer} ${p.url_evidence || ''}`.toLowerCase();
    if (p.layer === 'test/fixture' || low.includes('[test fixture]') || low.includes('lighthouse quality gaps')) {
      counts.info += 1;
    } else if (p.priority === 'P0' && (low.includes('kev') || low.includes('web-secret-') || p.layer === 'data leak')) {
      counts.most_critical += 1;
    } else if (p.priority === 'P0') {
      counts.critical += 1;
    } else if (p.priority === 'P1') {
      counts.high += 1;
    } else if (p.priority === 'P2') {
      counts.medium += 1;
    } else {
      counts.low += 1;
    }
  }
  for (const it of confirmedLive) {
    if (it.in_kev) counts.most_critical += 1;
    else if (it.severity === 'critical') counts.critical += 1;
    else if (it.severity === 'high') counts.high += 1;
    else if (it.severity === 'medium') counts.medium += 1;
    else counts.low += 1;
  }
  return counts;
}

export function FullReviewPage() {
  const [url, setUrl] = useState('');
  const [repoUrl, setRepoUrl] = useState('');
  const [autoDiscover, setAutoDiscover] = useState(true);
  const [useBrowser, setUseBrowser] = useState(true);
  const [checkVulns, setCheckVulns] = useState(true);
  const [runAi, setRunAi] = useState(true);
  const [selectedModels, setSelectedModels] = useState<string[]>([]);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [catalog, setCatalog] = useState<AiCatalogResponse | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<FullReviewReport | null>(null);
  const [aiBusy, setAiBusy] = useState(false);
  const [bountyBusy, setBountyBusy] = useState(false);
  const [bountyErr, setBountyErr] = useState<string | null>(null);
  const [bountyReport, setBountyReport] = useState<BountyTriageReport | null>(null);
  const [codeAuditReport, setCodeAuditReport] = useState<CodeAuditReport | null>(null);
  const [importedLh, setImportedLh] = useState<LighthouseImportResult | null>(null);
  const [lhErr, setLhErr] = useState<string | null>(null);
  const [lhBusy, setLhBusy] = useState(false);
  const [severityFilter, setSeverityFilter] = useState<string>('all');

  async function onLighthouseUpload(file: File | undefined) {
    if (!file) return;
    setLhBusy(true);
    setLhErr(null);
    try {
      const res = await importLighthouseJson(file);
      setImportedLh(res);
    } catch (ex) {
      setLhErr(ex instanceof Error ? ex.message : 'Failed to import Lighthouse JSON');
    } finally {
      setLhBusy(false);
    }
  }

  useEffect(() => {
    let cancelled = false;
    fetchHealth()
      .then((h) => {
        if (!cancelled) setHealth(h);
      })
      .catch(() => {});
    fetchAiCatalog()
      .then((c) => {
        if (!cancelled) {
          setCatalog(c);
          const names = c.installed_models.map((m) => m.name);
          const cisco = names.filter((n) => n.toLowerCase().includes('foundation-sec'));
          const defaults = cisco.length > 0 ? cisco.slice(0, 2) : names.slice(0, 2);
          setSelectedModels(defaults);
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, []);

  const toggleModel = (name: string) => {
    setSelectedModels((prev) => {
      if (prev.includes(name)) return prev.filter((m) => m !== name);
      if (prev.length >= 3) return prev;
      return [...prev, name];
    });
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!url.trim().startsWith('https://')) {
      setError('Enter a public https:// website URL.');
      return;
    }
    if (repoUrl.trim() && !repoUrl.trim().startsWith('https://')) {
      setError('GitHub repository URL must start with https://.');
      return;
    }
    setSubmitting(true);
    setBountyReport(null);
    setBountyErr(null);
    setImportedLh(null);
    setLhErr(null);
    try {
      const res = await runFullReview({
        url: url.trim(),
        repo_url: repoUrl.trim() || undefined,
        auto_discover_repo: autoDiscover,
        use_browser: useBrowser,
        check_vulns: checkVulns,
        run_ai: runAi,
        models: selectedModels,
      });
      setReport(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Full review failed.');
    } finally {
      setSubmitting(false);
    }
  };

  const lh = importedLh?.lighthouse || report?.web_audit.lighthouse;
  const net = report?.web_audit.network;
  const installed = catalog?.installed_models || [];

  return (
    <div className="space-y-6">
      <div className="border-b border-[var(--border)] pb-4">
        <h1 className="text-2xl font-semibold tracking-tight">Full Review (URL → GitHub → AI Council)</h1>
        <p className="mt-1 text-[13px] text-[var(--ink-secondary)]">
          Audits a live website (headers, TLS, HTML/a11y/SEO, assets, Chrome DevTools console/network, Lighthouse-style scores), links &amp; scans its GitHub repo, correlates root causes across both, and runs Cisco Foundation-Sec / local open-weight AI review.
        </p>
      </div>

      <form onSubmit={handleSubmit} className="panel space-y-5 rounded-[6px] p-5">
        <div className="grid gap-4 md:grid-cols-2">
          <div className="space-y-1.5">
            <label htmlFor="fr-web-url" className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-[var(--ink-muted)]">
              <Globe className="h-3.5 w-3.5" /> Live Website URL (required)
            </label>
            <input
              id="fr-web-url"
              type="url"
              required
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://example.com"
              className="input-field w-full rounded-[4px] px-3 py-2 font-mono text-[13px]"
            />
          </div>
          <div className="space-y-1.5">
            <label htmlFor="fr-repo-url" className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-[var(--ink-muted)]">
              <GitBranch className="h-3.5 w-3.5" /> GitHub Repo URL (optional — auto-discovers if blank)
            </label>
            <input
              id="fr-repo-url"
              type="url"
              value={repoUrl}
              onChange={(e) => setRepoUrl(e.target.value)}
              placeholder="https://github.com/org/repo"
              className="input-field w-full rounded-[4px] px-3 py-2 font-mono text-[13px]"
            />
          </div>
        </div>

        <div className="grid gap-3 border-t border-[var(--border)] pt-4 sm:grid-cols-2 lg:grid-cols-4 text-xs">
          <label className="flex cursor-pointer items-start gap-2">
            <input type="checkbox" checked={autoDiscover} onChange={(e) => setAutoDiscover(e.target.checked)} className="mt-0.5 accent-[var(--ink)]" />
            <span>
              <span className="font-medium text-[var(--ink)]">Auto-link GitHub repo</span>
              <span className="block text-[11px] text-[var(--ink-muted)]">Find public repo links on page</span>
            </span>
          </label>
          <label className="flex cursor-pointer items-start gap-2">
            <input type="checkbox" checked={useBrowser} onChange={(e) => setUseBrowser(e.target.checked)} className="mt-0.5 accent-[var(--ink)]" />
            <span>
              <span className="font-medium text-[var(--ink)]">DevTools + Lighthouse</span>
              <span className="block text-[11px] text-[var(--ink-muted)]">
                {health?.browser_available
                  ? `${health.browser_engine}${health.lighthouse_available ? ' + lighthouse' : ' (heuristic LH)'}`
                  : 'Passive fallback on lean Docker'}
              </span>
            </span>
          </label>
          <label className="flex cursor-pointer items-start gap-2">
            <input type="checkbox" checked={checkVulns} onChange={(e) => setCheckVulns(e.target.checked)} className="mt-0.5 accent-[var(--ink)]" />
            <span>
              <span className="font-medium text-[var(--ink)]">OSV + KEV/EPSS on repo</span>
              <span className="block text-[11px] text-[var(--ink-muted)]">Third-party PURLs only</span>
            </span>
          </label>
          <label className="flex cursor-pointer items-start gap-2">
            <input type="checkbox" checked={runAi} onChange={(e) => setRunAi(e.target.checked)} className="mt-0.5 accent-[var(--ink)]" />
            <span>
              <span className="font-medium text-[var(--ink)]">Cybersecurity AI review</span>
              <span className="block text-[11px] text-[var(--ink-muted)]">
                {catalog?.cisco_models_detected ? 'Cisco Foundation-Sec ready' : 'Open-weight council'}
              </span>
            </span>
          </label>
        </div>

        {runAi && (
          <div className="space-y-2 border-t border-[var(--border)] pt-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">
                Select up to 3 models (Cisco Foundation-Sec prioritized automatically)
              </span>
              {!catalog?.cisco_models_detected && (
                <Link to="/ai" className="font-mono text-[11px] text-[var(--accent)] hover:underline">
                  Add Cisco Foundation-Sec-8B / Reasoning →
                </Link>
              )}
            </div>
            {installed.length > 0 ? (
              <div className="flex flex-wrap gap-2">
                {installed.map((m) => {
                  const checked = selectedModels.includes(m.name);
                  const disabled = !checked && selectedModels.length >= 3;
                  return (
                    <label
                      key={m.name}
                      className={`inline-flex cursor-pointer items-center gap-1.5 rounded-[4px] border px-2.5 py-1 font-mono text-[11px] ${
                        checked
                          ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--ink)]'
                          : 'border-[var(--border)] bg-[var(--surface-subtle)] text-[var(--ink-secondary)]'
                      } ${disabled ? 'opacity-50' : ''}`}
                    >
                      <input type="checkbox" checked={checked} disabled={disabled} onChange={() => toggleModel(m.name)} className="accent-[var(--accent)]" />
                      {m.name}
                      {m.is_security_specialist && <span className="text-[9px] uppercase text-[var(--ok)]">spec</span>}
                    </label>
                  );
                })}
              </div>
            ) : (
              <p className="font-mono text-[11px] text-[var(--ink-muted)]">
                No local LLM reachable — deterministic logic solver will still produce the full correlated action plan.
              </p>
            )}
          </div>
        )}

        {error && (
          <div
            role="alert"
            className="flex items-start gap-2 rounded-[4px] border px-3.5 py-2.5 text-xs"
            style={{ borderColor: 'var(--danger-border)', backgroundColor: 'var(--danger-soft)', color: 'var(--danger)' }}
          >
            <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[var(--border)] pt-4">
          <span className="font-mono text-[11px] text-[var(--ink-muted)]">
            Read-only defensive review · Zero exploit payloads · Redacted dossier only
          </span>
          <button
            type="submit"
            disabled={submitting}
            className="btn-primary inline-flex h-9 items-center gap-2 rounded-[4px] px-5 text-[13px] font-medium disabled:opacity-60"
          >
            {submitting && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
            {submitting ? 'Running full review...' : 'Run full review'}
          </button>
        </div>
      </form>

      <div className="panel flex flex-wrap items-center justify-between gap-3 rounded-[6px] p-3.5 text-xs">
        <div className="space-y-0.5">
          <div className="inline-flex items-center gap-1.5 font-semibold text-[var(--ink)]">
            <Gauge className="h-4 w-4 text-[var(--accent)]" />
            Import Real Chrome Lighthouse JSON (Works on Logged-In Pages)
          </div>
          <p className="text-[11px] text-[var(--ink-secondary)]">
            Chrome DevTools → Lighthouse → Analyze → <strong>Save as JSON</strong>, then upload here. No session cookies leave your browser.
          </p>
        </div>
        <div className="flex items-center gap-2">
          {importedLh && (
            <>
              <span className="font-mono text-[10px]" style={{ color: 'var(--ok)' }}>
                Loaded v{importedLh.version} ({importedLh.url || 'unknown URL'} · {importedLh.lighthouse.performance}/{importedLh.lighthouse.accessibility}/{importedLh.lighthouse.best_practices}/{importedLh.lighthouse.seo})
              </span>
              <button
                type="button"
                onClick={() => {
                  setImportedLh(null);
                  setLhErr(null);
                }}
                className="btn-secondary h-8 rounded-[4px] px-2.5 font-mono text-[11px]"
              >
                Clear
              </button>
            </>
          )}
          <label className="btn-secondary inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-[4px] px-3 font-mono text-[11px]">
            {lhBusy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Upload className="h-3.5 w-3.5" />}
            {importedLh ? 'Replace JSON' : 'Upload .json'}
            <input
              type="file"
              accept=".json,application/json"
              className="hidden"
              onChange={(e) => {
                void onLighthouseUpload(e.target.files?.[0]);
                e.target.value = '';
              }}
            />
          </label>
        </div>
        {lhErr && (
          <div role="alert" className="w-full rounded-[4px] border px-3 py-1.5 text-[11px]" style={{ borderColor: 'var(--danger-border)', backgroundColor: 'var(--danger-soft)', color: 'var(--danger)' }}>
            {lhErr}
          </div>
        )}
      </div>

      {!report && importedLh && (
        <section className="panel space-y-3 rounded-[6px] p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="inline-flex items-center gap-1.5 text-sm font-semibold">
              <Gauge className="h-4 w-4 text-[var(--accent)]" />
              Real Chrome Lighthouse ({importedLh.lighthouse.engine})
            </div>
            <span className="font-mono text-[10px] text-[var(--ink-muted)]">{importedLh.url}</span>
          </div>
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            {[
              { label: 'Performance', value: importedLh.lighthouse.performance },
              { label: 'Accessibility', value: importedLh.lighthouse.accessibility },
              { label: 'Best Practices', value: importedLh.lighthouse.best_practices },
              { label: 'SEO', value: importedLh.lighthouse.seo },
            ].map((c) => (
              <div key={c.label} className="rounded-[6px] border border-[var(--border)] bg-[var(--surface-subtle)] p-3 text-center">
                <div className="tabular font-mono text-2xl font-bold" style={{ color: scoreTone(c.value) }}>{c.value}</div>
                <div className="mt-0.5 font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">{c.label}</div>
              </div>
            ))}
          </div>
          <div className="font-mono text-[10px] text-[var(--ink-muted)]">{importedLh.lighthouse.note}</div>
        </section>
      )}

      <CodeInspectorPanel
        selectedModel={selectedModels[0] || undefined}
        availableModels={installed.map((m) => m.name)}
        onReport={setCodeAuditReport}
      />

      <UnifiedReportPanel
        review={report}
        bounty={bountyReport}
        codeAudit={codeAuditReport}
        lhFindings={importedLh?.security_findings || null}
      />

      {report && (() => {
        const preCounts = preTriageSeverityCounts(report);
        const filteredBountyItems = bountyReport
          ? severityFilter === 'all'
            ? bountyReport.items
            : bountyReport.items.filter((it) => it.severity_level === severityFilter)
          : [];
        return (
        <div className="space-y-6">
          <section className="panel space-y-2.5 rounded-[6px] p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="font-mono text-[11px] uppercase tracking-wider text-[var(--ink-muted)]">
                Vulnerabilities Found by Severity Level
              </div>
              <span className="font-mono text-[10px] text-[var(--ink-muted)]">
                Action plan &amp; confirmed-live CVEs ({report.web_audit.findings.length} raw web finding(s) below · passive URL only)
              </span>
            </div>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
              {SEVERITY_META.map((m) => (
                <div
                  key={m.key}
                  className="rounded-[5px] border px-3 py-2 text-center"
                  style={{ borderColor: preCounts[m.key] > 0 ? m.border : 'var(--border)', backgroundColor: preCounts[m.key] > 0 && m.key !== 'info' ? m.bg : 'var(--surface-subtle)' }}
                >
                  <div
                    className="tabular font-mono text-xl font-bold"
                    style={{ color: preCounts[m.key] > 0 ? m.color : 'var(--ink-muted)' }}
                  >
                    {preCounts[m.key] || 0}
                  </div>
                  <div
                    className="mt-0.5 font-mono text-[10px] uppercase tracking-wider"
                    style={{ color: preCounts[m.key] > 0 && (m.key === 'most_critical' || m.key === 'critical' || m.key === 'high') ? m.color : 'var(--ink-muted)' }}
                  >
                    {m.label}
                  </div>
                </div>
              ))}
            </div>
          </section>

          {lh && (
            <section className="panel space-y-3 rounded-[6px] p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="inline-flex items-center gap-1.5 text-sm font-semibold">
                  <Gauge className="h-4 w-4 text-[var(--accent)]" />
                  {importedLh ? `Real Chrome Lighthouse (${lh.engine}) — ${importedLh.url}` : `Lighthouse-style scores (${lh.engine})`}
                </div>
                <span className="font-mono text-[10px] text-[var(--ink-muted)]">{lh.note}</span>
              </div>
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                {[
                  { label: 'Performance', value: lh.performance },
                  { label: 'Accessibility', value: lh.accessibility },
                  { label: 'Best Practices', value: lh.best_practices },
                  { label: 'SEO', value: lh.seo },
                ].map((c) => (
                  <div key={c.label} className="rounded-[6px] border border-[var(--border)] bg-[var(--surface-subtle)] p-3 text-center">
                    <div className="tabular font-mono text-2xl font-bold" style={{ color: scoreTone(c.value) }}>{c.value}</div>
                    <div className="mt-0.5 font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">{c.label}</div>
                  </div>
                ))}
              </div>
              {lh.audits.some((a) => !a.passed) && (
                <div className="flex flex-wrap gap-1.5 pt-1 text-[11px]">
                  {lh.audits.filter((a) => !a.passed).slice(0, 12).map((a) => (
                    <span key={a.id} className="rounded-[3px] border border-[var(--warn-border)] bg-[var(--warn-soft)] px-2 py-0.5 font-mono text-[10px]" style={{ color: 'var(--warn)' }}>
                      [{a.category}] {a.title}{a.detail ? ` (${a.detail})` : ''}
                    </span>
                  ))}
                </div>
              )}
            </section>
          )}

          {report.repo_summary ? (
            <div className="panel flex flex-wrap items-center justify-between gap-3 rounded-[6px] p-4 text-xs">
              <div className="space-y-1">
                <div className="inline-flex items-center gap-1.5 font-semibold text-[var(--ink)]">
                  <ShieldCheck className="h-4 w-4 text-[var(--ok)]" />
                  Linked repo scanned: {report.repo_summary.root_name}
                </div>
                <div className="font-mono text-[11px] text-[var(--ink-secondary)]">
                  {report.repo_summary.component_count} comps · {report.repo_summary.vuln_count} CVEs ({report.repo_summary.kev_count} KEV) ·{' '}
                  {report.repo_summary.security_count} code/config/leak findings · {report.repo_summary.duration_ms.toFixed(0)} ms
                </div>
                {report.repo_summary.deployments.length > 0 && (
                  <div className="font-mono text-[10px] text-[var(--ink-muted)]">
                    deployments: {report.repo_summary.deployments.join(', ')}
                  </div>
                )}
              </div>
              {report.repo_summary.scan_id && (
                <Link
                  to={`/scans/${report.repo_summary.scan_id}`}
                  className="btn-secondary inline-flex items-center gap-1 rounded-[4px] px-3 py-1.5 font-mono text-[11px] font-medium"
                >
                  Open full SBOM &amp; code scan <ArrowUpRight className="h-3.5 w-3.5" />
                </Link>
              )}
            </div>
          ) : report.repo_error ? (
            <div className="rounded-[4px] border px-4 py-2.5 text-xs" style={{ borderColor: 'var(--warn-border)', backgroundColor: 'var(--warn-soft)', color: 'var(--warn)' }}>
              Linked repo scan skipped/failed: {report.repo_error}
            </div>
          ) : (
            <div className="panel rounded-[6px] p-3.5 text-xs text-[var(--ink-muted)]">
              No GitHub repository URL provided or auto-discovered from the website HTML. Pass one above to correlate live errors with source code.
            </div>
          )}

          <section className="panel space-y-3 rounded-[6px] p-4 text-xs">
            <div className="font-mono text-[11px] uppercase tracking-wider text-[var(--ink-muted)]">
              Correlated Logic Solver &amp; Root-Cause Action Plan ({report.action_plan.length})
            </div>
            {report.action_plan.length === 0 ? (
              <p className="text-[var(--ok)] font-mono text-[11px]">No priority gaps correlated.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full table-fixed divide-y divide-[var(--border)] text-left">
                  <thead className="bg-[var(--surface-subtle)] font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">
                    <tr>
                      <th className="w-[58px] px-3 py-2">Prio</th>
                      <th className="w-[108px] px-3 py-2">Layer</th>
                      <th className="w-[33%] px-3 py-2">Issue &amp; Logic Chain</th>
                      <th className="w-[26%] px-3 py-2">URL / Repo Evidence</th>
                      <th className="px-3 py-2">Fix &amp; Verify</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border)] align-top">
                    {report.action_plan.map((item, i) => {
                      const st = prioTone(item.priority);
                      return (
                        <tr key={`${item.title}-${i}`}>
                          <td className="px-3 py-2.5">
                            <span className="inline-block rounded-[3px] border px-1.5 py-0.5 font-mono text-[10px] font-bold" style={{ color: st.color, backgroundColor: st.bg, borderColor: st.border }}>
                              {item.priority}
                            </span>
                          </td>
                          <td className="px-3 py-2.5 font-mono text-[10px] uppercase text-[var(--ink-muted)] break-words">{item.layer}</td>
                          <td className="px-3 py-2.5 space-y-1 break-words [overflow-wrap:anywhere]">
                            <div className="font-medium text-[var(--ink)]">{item.title}</div>
                            <div className="text-[11px] text-[var(--ink-secondary)]">{item.logic_chain}</div>
                          </td>
                          <td className="px-3 py-2.5 font-mono text-[10px] text-[var(--ink-muted)] space-y-1 break-words [overflow-wrap:anywhere]">
                            {item.url_evidence && <div>URL: {item.url_evidence}</div>}
                            {item.repo_evidence && <div className="text-[var(--accent)]">Repo: {item.repo_evidence}</div>}
                          </td>
                          <td className="px-3 py-2.5 space-y-1 text-[11px] break-words">
                            <div className="text-[var(--ink)]">{item.fix_steps[0]}</div>
                            <div className="text-[var(--ink-muted)]">Verify: {item.verify_check}</div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <RepoCodeFindingsSection
            findings={report.code_findings || []}
            scanId={report.repo_summary?.scan_id}
            selectedModel={selectedModels[0] || undefined}
          />

          {report.applicability && report.applicability.total_evaluated > 0 && (
            <section className="panel space-y-3 rounded-[6px] p-4 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="font-mono text-[11px] uppercase tracking-wider text-[var(--ink-muted)]">
                  CVE Applicability &amp; Impact (&ldquo;Can it affect the live site?&rdquo;)
                </div>
                <div className="font-mono text-[10px] text-[var(--ink-secondary)]">
                  <span style={{ color: 'var(--danger)' }}>{report.applicability.confirmed_live} live</span> ·{' '}
                  <span style={{ color: 'var(--warn)' }}>{report.applicability.reachable_runtime} direct runtime</span> ·{' '}
                  <span>{report.applicability.transitive_runtime} transitive</span> ·{' '}
                  <span style={{ color: 'var(--ok)' }}>{report.applicability.dev_or_build_only} dev/build only</span>
                </div>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full table-fixed divide-y divide-[var(--border)] text-left">
                  <thead className="bg-[var(--surface-subtle)] font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">
                    <tr>
                      <th className="w-[140px] px-3 py-2">CVE / Package</th>
                      <th className="w-[130px] px-3 py-2">Status</th>
                      <th className="w-[115px] px-3 py-2">Surface</th>
                      <th className="px-3 py-2">Why &amp; Evidence</th>
                      <th className="w-[95px] px-3 py-2">Fix</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border)] align-top">
                    {report.applicability.items.slice(0, 20).map((it, idx) => {
                      const stColor =
                        it.status === 'confirmed_live'
                          ? 'var(--danger)'
                          : it.status === 'reachable_runtime'
                            ? 'var(--warn)'
                            : it.status === 'dev_or_build_only'
                              ? 'var(--ok)'
                              : 'var(--ink-secondary)';
                      return (
                        <tr key={`${it.vuln_id}-${it.package}-${idx}`}>
                          <td className="px-3 py-2 font-mono text-[10px] break-words [overflow-wrap:anywhere]">
                            <div className="font-semibold text-[var(--ink)]">{it.vuln_id}</div>
                            <div className="text-[var(--ink-muted)]">{it.package}@{it.version || '?'}</div>
                          </td>
                          <td className="px-3 py-2 font-mono text-[10px] uppercase" style={{ color: stColor }}>
                            {it.status.replace(/_/g, ' ')}
                            {it.in_kev && <span className="ml-1 rounded bg-[#7f1d1d] px-1 text-[9px] text-white">KEV</span>}
                          </td>
                          <td className="px-3 py-2 font-mono text-[10px] text-[var(--ink-muted)]">{it.surface.replace(/_/g, ' ')}</td>
                          <td className="px-3 py-2 text-[11px] break-words [overflow-wrap:anywhere]">
                            <div className="text-[var(--ink-secondary)]">{it.reason}</div>
                            {it.evidence && <div className="font-mono text-[10px] text-[var(--ink-muted)]">{it.evidence}</div>}
                          </td>
                          <td className="px-3 py-2 font-mono text-[10px] text-[var(--ok)] break-words">
                            {it.fixed_version || '—'}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          {report.owasp_matrix && report.owasp_matrix.length > 0 && (
            <section className="panel space-y-3 rounded-[6px] p-4 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="font-mono text-[11px] uppercase tracking-wider text-[var(--ink-muted)]">
                  OWASP Top 10 (2021) Coverage Matrix
                </div>
                <span className="font-mono text-[10px] text-[var(--ink-muted)]">
                  Explicitly shows what passive URL inspection covers vs what requires source repo access.
                </span>
              </div>
              <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-5">
                {report.owasp_matrix.map((cat) => {
                  const col =
                    cat.status === 'gaps_found'
                      ? 'var(--warn)'
                      : cat.status === 'pass'
                        ? 'var(--ok)'
                        : cat.status === 'repo_required'
                          ? 'var(--accent)'
                          : 'var(--ink-muted)';
                  return (
                    <div key={cat.code} className="rounded-[4px] border border-[var(--border)] bg-[var(--surface-subtle)] p-2.5 space-y-1">
                      <div className="flex items-center justify-between font-mono text-[10px]">
                        <span className="font-bold text-[var(--ink)]">{cat.code}</span>
                        <span className="uppercase" style={{ color: col }}>
                          {cat.status.replace(/_/g, ' ')}
                        </span>
                      </div>
                      <div className="text-[11px] font-medium text-[var(--ink)]">{cat.title}</div>
                      <div className="text-[10px] text-[var(--ink-muted)]">{cat.note}</div>
                    </div>
                  );
                })}
              </div>
            </section>
          )}

          {net && (
            <section className="panel space-y-3 rounded-[6px] p-4 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="inline-flex items-center gap-1.5 text-sm font-semibold">
                  <Network className="h-4 w-4 text-[var(--accent)]" />
                  DevTools Network Usage
                </div>
                <div className="font-mono text-[11px] text-[var(--ink-secondary)]">
                  {net.total_requests} requests · {net.total_transfer_kb.toFixed(1)} KB · {net.failed_count} failed
                  {net.duplicate_urls.length > 0 ? ` · ${net.duplicate_urls.length} dup URL(s)` : ''}
                </div>
              </div>
              <div className="grid gap-2 sm:grid-cols-3 lg:grid-cols-6">
                {Object.entries(net.by_type).map(([rt, stat]) => (
                  <div key={rt} className="rounded-[4px] border border-[var(--border)] bg-[var(--surface-subtle)] p-2 font-mono text-[10px]">
                    <div className="uppercase text-[var(--ink-muted)]">{rt}</div>
                    <div className="mt-0.5 text-xs font-semibold text-[var(--ink)]">{stat.count} · {stat.kb} KB</div>
                  </div>
                ))}
              </div>
              {net.slowest.length > 0 && (
                <div className="overflow-x-auto">
                  <table className="min-w-full divide-y divide-[var(--border)] text-left font-mono text-[10px]">
                    <thead className="text-[var(--ink-muted)] uppercase">
                      <tr>
                        <th className="px-2 py-1.5">Slowest Requests</th>
                        <th className="px-2 py-1.5">Type</th>
                        <th className="px-2 py-1.5">Status</th>
                        <th className="px-2 py-1.5 text-right">Size</th>
                        <th className="px-2 py-1.5 text-right">Duration</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--border)]">
                      {net.slowest.map((req, idx) => (
                        <tr key={`${req.url}-${idx}`}>
                          <td className="max-w-sm truncate px-2 py-1.5 text-[var(--ink)]" title={req.url}>{req.url}</td>
                          <td className="px-2 py-1.5 text-[var(--ink-muted)]">{req.resource_type}</td>
                          <td className="px-2 py-1.5" style={{ color: req.failed ? 'var(--danger)' : 'var(--ok)' }}>{req.status_code ?? '—'}</td>
                          <td className="tabular px-2 py-1.5 text-right text-[var(--ink-secondary)]">{(req.transfer_bytes / 1024).toFixed(1)} KB</td>
                          <td className="tabular px-2 py-1.5 text-right text-[var(--ink)]">{req.duration_ms.toFixed(0)} ms</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          )}

          {report.ai_review && (
            <section className="panel space-y-3 rounded-[6px] p-4 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="inline-flex items-center gap-1.5 text-sm font-semibold">
                  <Cpu className="h-4 w-4 text-[var(--accent)]" />
                  Cybersecurity AI Council Review
                </div>
                <span className="font-mono text-[10px] text-[var(--ink-muted)]">{report.ai_review.note}</span>
              </div>
              {report.ai_review.verdicts.length === 0 ? (
                <p className="text-[var(--ink-muted)]">No model verdicts returned (deterministic logic plan above remains active).</p>
              ) : (
                <div className="grid gap-3 lg:grid-cols-2">
                  {report.ai_review.verdicts.map((v) => (
                    <div key={v.model} className="rounded-[6px] border border-[var(--border)] bg-[var(--surface-subtle)] p-3.5 space-y-2">
                      <div className="flex items-center justify-between gap-2 font-mono text-[11px]">
                        <span className="font-semibold text-[var(--ink)]">{v.model}</span>
                        {v.is_cisco_model && (
                          <span className="rounded-[3px] border border-[var(--ok-border)] bg-[var(--ok-soft)] px-1.5 py-0.5 text-[9px] uppercase" style={{ color: 'var(--ok)' }}>
                            Cisco Foundation AI
                          </span>
                        )}
                      </div>
                      {v.error ? (
                        <p className="font-mono text-[11px]" style={{ color: 'var(--warn)' }}>{v.error}</p>
                      ) : (
                        <>
                          <p className="leading-relaxed text-[var(--ink)]">{v.executive_verdict}</p>
                          {v.reasoning_summary && (
                            <details className="rounded border border-[var(--border)] bg-[var(--surface)] p-2">
                              <summary className="cursor-pointer font-mono text-[10px] text-[var(--ink-muted)]">Reasoning trace</summary>
                              <p className="mt-1 whitespace-pre-wrap text-[10px] text-[var(--ink-secondary)]">{v.reasoning_summary}</p>
                            </details>
                          )}
                          {v.root_causes.length > 0 && (
                            <ul className="space-y-1.5 border-t border-[var(--border)] pt-2">
                              {v.root_causes.map((rc, ri) => (
                                <li key={ri} className="text-[11px]">
                                  <span className="font-mono text-[10px] font-bold text-[var(--accent)]">[{rc.fix_order} · {rc.layer}]</span>{' '}
                                  <strong className="text-[var(--ink)]">{rc.issue_ref}:</strong>{' '}
                                  <span className="text-[var(--ink-secondary)]">{rc.reasoning}</span>
                                </li>
                              ))}
                            </ul>
                          )}
                          {v.quick_wins.length > 0 && (
                            <div className="border-t border-[var(--border)] pt-2 font-mono text-[10px] text-[var(--ink-secondary)]">
                              Quick wins: {v.quick_wins.join(' | ')}
                            </div>
                          )}
                        </>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </section>
          )}

          <section className="panel space-y-3 rounded-[6px] p-4 text-xs">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="space-y-0.5">
                <div className="text-sm font-semibold text-[var(--ink)]">
                  Weighted Bug-Bounty AI Triage &amp; Disclosure Draft
                </div>
                <p className="text-[11px] text-[var(--ink-secondary)]">
                  Weights specialist open-weight models (Cisco Foundation-Sec 1.5×, security/coder 1.2×, general 1.0×), filters hygiene/fixture noise deterministically, checks RFC 9116 <code className="font-mono">security.txt</code> safe-harbor status, and generates a defensive HackerOne/Bugcrowd-ready Markdown draft.
                </p>
              </div>
              <button
                type="button"
                disabled={bountyBusy}
                onClick={async () => {
                  setBountyBusy(true);
                  setBountyErr(null);
                  try {
                    setSeverityFilter('all');
                    setBountyReport(await runBountyTriage(report, selectedModels));
                  } catch (err) {
                    setBountyErr(err instanceof Error ? err.message : 'Bug-bounty triage failed');
                  } finally {
                    setBountyBusy(false);
                  }
                }}
                className="btn-primary inline-flex h-8 shrink-0 items-center gap-1.5 rounded-[4px] px-3.5 text-xs font-medium disabled:opacity-60"
              >
                {bountyBusy && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                {bountyReport ? 'Re-run weighted triage' : 'Run weighted bounty triage'}
              </button>
            </div>
            {bountyErr && (
              <div role="alert" className="rounded-[4px] border px-3 py-2 text-xs" style={{ borderColor: 'var(--danger-border)', backgroundColor: 'var(--danger-soft)', color: 'var(--danger)' }}>
                {bountyErr}
              </div>
            )}
            {bountyReport && (
              <div className="space-y-3 border-t border-[var(--border)] pt-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="font-mono text-[11px] text-[var(--ink-secondary)]">
                    <span style={{ color: 'var(--danger)' }}>{bountyReport.likely_valid_count} likely valid</span> ·{' '}
                    <span style={{ color: 'var(--warn)' }}>{bountyReport.manual_triage_count} manual triage</span> ·{' '}
                    <span>{bountyReport.informational_count} informational</span> ·{' '}
                    <span style={{ color: 'var(--ok)' }}>{bountyReport.noise_filtered_count} noise filtered</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <CopyButton text={bountyReport.markdown_draft} label="Copy Markdown" />
                    <button
                      type="button"
                      onClick={() => {
                        const blob = new Blob([bountyReport.markdown_draft], { type: 'text/markdown;charset=utf-8' });
                        const u = URL.createObjectURL(blob);
                        const a = document.createElement('a');
                        a.href = u;
                        a.download = 'bounty-triage-report.md';
                        document.body.appendChild(a);
                        a.click();
                        a.remove();
                        URL.revokeObjectURL(u);
                      }}
                      className="btn-secondary inline-flex h-7 items-center gap-1 rounded-[4px] px-2.5 font-mono text-[11px]"
                    >
                      <Download className="h-3 w-3" /> Download .md
                    </button>
                  </div>
                </div>
                <div className="rounded-[4px] border border-[var(--border)] bg-[var(--surface-subtle)] px-3 py-2 text-[11px] text-[var(--ink-secondary)]">
                  <strong>Safe-harbor check:</strong> {bountyReport.safe_harbor.note}
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => setSeverityFilter('all')}
                    className="rounded-[4px] border px-2.5 py-1 font-mono text-[10px] uppercase tracking-wider"
                    style={{
                      borderColor: severityFilter === 'all' ? 'var(--accent)' : 'var(--border)',
                      backgroundColor: severityFilter === 'all' ? 'var(--accent-soft)' : 'var(--surface-subtle)',
                      color: severityFilter === 'all' ? 'var(--accent)' : 'var(--ink-secondary)',
                    }}
                  >
                    All ({bountyReport.items.length})
                  </button>
                  {SEVERITY_META.map((m) => {
                    const cnt = bountyReport.severity_counts?.[m.key] ?? 0;
                    const active = severityFilter === m.key;
                    return (
                      <button
                        key={m.key}
                        type="button"
                        onClick={() => setSeverityFilter(active ? 'all' : m.key)}
                        className="rounded-[4px] border px-2.5 py-1 font-mono text-[10px] uppercase tracking-wider transition-opacity"
                        style={{
                          borderColor: active || cnt > 0 ? m.border : 'var(--border)',
                          backgroundColor: active || (cnt > 0 && m.key !== 'info') ? m.bg : 'var(--surface-subtle)',
                          color: active || cnt > 0 ? m.color : 'var(--ink-muted)',
                          opacity: cnt === 0 && !active ? 0.65 : 1,
                        }}
                      >
                        {m.label} ({cnt})
                      </button>
                    );
                  })}
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full table-fixed divide-y divide-[var(--border)] text-left">
                    <thead className="bg-[var(--surface-subtle)] font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">
                      <tr>
                        <th className="w-[108px] px-3 py-2">Level</th>
                        <th className="w-[54px] px-3 py-2">Sig</th>
                        <th className="w-[130px] px-3 py-2">Class / Conf</th>
                        <th className="w-[30%] px-3 py-2">Candidate</th>
                        <th className="px-3 py-2">Weighted Model Votes &amp; Remediation</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--border)] align-top">
                      {filteredBountyItems.length === 0 ? (
                        <tr>
                          <td colSpan={5} className="px-3 py-4 text-center font-mono text-[11px] text-[var(--ink-muted)]">
                            No items at level &ldquo;{sevMeta(severityFilter).label}&rdquo;.
                          </td>
                        </tr>
                      ) : filteredBountyItems.map((it) => {
                        const sm = sevMeta(it.severity_level);
                        const clsColor =
                          it.final_class === 'likely_valid'
                            ? 'var(--danger)'
                            : it.final_class === 'needs_manual_triage'
                              ? 'var(--warn)'
                              : it.final_class === 'out_of_scope_noise'
                                ? 'var(--ok)'
                                : 'var(--ink-muted)';
                        return (
                          <tr key={it.item_id}>
                            <td className="px-3 py-2">
                              <span
                                className="inline-block rounded-[3px] border px-1.5 py-0.5 font-mono text-[9px] font-bold uppercase tracking-wider"
                                style={{ color: sm.color, backgroundColor: sm.bg, borderColor: sm.border }}
                              >
                                {sm.label}
                              </span>
                            </td>
                            <td className="tabular px-3 py-2 font-mono text-[11px] font-bold">{it.signal_score}</td>
                            <td className="px-3 py-2 font-mono text-[10px]">
                              <div className="uppercase" style={{ color: clsColor }}>{it.final_class.replace(/_/g, ' ')}</div>
                              <div className="text-[var(--ink-muted)]">{it.confidence_pct.toFixed(0)}% conf</div>
                            </td>
                            <td className="px-3 py-2 break-words [overflow-wrap:anywhere]">
                              <div className="font-medium text-[var(--ink)]">{it.title}</div>
                              <div className="mt-0.5 text-[10px] text-[var(--ink-muted)]">{it.item_id} · {it.layer}</div>
                            </td>
                            <td className="px-3 py-2 space-y-1 text-[11px] break-words [overflow-wrap:anywhere]">
                              {it.votes.map((vt) => (
                                <div key={vt.model} className="text-[10px]">
                                  <span className="font-mono text-[var(--ink)]">{vt.model}</span>{' '}
                                  <span className="font-mono text-[var(--accent)]">({vt.weight}×)</span>{' '}
                                  <span className="font-mono uppercase text-[var(--ink-muted)]">[{vt.verdict}]</span>{' '}
                                  <span className="text-[var(--ink-secondary)]">{vt.rationale}</span>
                                </div>
                              ))}
                              <div className="text-[10px] text-[var(--ink-secondary)]">Fix: {it.remediation}</div>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </section>

          <WebAuditPanel
            report={report.web_audit}
            useBrowser={useBrowser}
            aiTriage={false}
            aiModels={installed.map((m) => m.name)}
            selectedModel={selectedModels[0] || ''}
            onModelChange={(m) => setSelectedModels((prev) => [m, ...prev.filter((x) => x !== m)].slice(0, 3))}
            aiLoading={aiBusy}
            onRunAi={async () => {
              setAiBusy(true);
              try {
                const updated = await runWebAudit(report.web_audit.url, {
                  useBrowser,
                  aiTriage: true,
                  model: selectedModels[0] || undefined,
                });
                setReport((prev) => (prev ? { ...prev, web_audit: updated } : prev));
              } finally {
                setAiBusy(false);
              }
            }}
          />
        </div>
        );
      })()}
    </div>
  );
}
