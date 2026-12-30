import { useState } from 'react';
import { Download, Loader2, Lock, ShieldAlert, Sparkles } from 'lucide-react';
import {
  downloadWebAuditHtml,
  downloadWebAuditSarif,
  sendWebAuditChat,
  type ChatMessage,
  type WebAuditReport,
} from '../api';
import { CopyButton } from './CopyButton';

interface Props {
  report: WebAuditReport;
  useBrowser: boolean;
  aiTriage: boolean;
  aiModels: string[];
  selectedModel: string;
  onModelChange: (m: string) => void;
  onRunAi: () => void;
  aiLoading: boolean;
}

const GRADE_STYLE: Record<string, { color: string; bg: string; border: string }> = {
  'A+': { color: 'var(--ok)', bg: 'var(--ok-soft)', border: 'var(--ok-border)' },
  A: { color: 'var(--ok)', bg: 'var(--ok-soft)', border: 'var(--ok-border)' },
  B: { color: 'var(--accent)', bg: 'var(--accent-soft)', border: 'var(--border-strong)' },
  C: { color: 'var(--warn)', bg: 'var(--warn-soft)', border: 'var(--warn-border)' },
  D: { color: 'var(--danger)', bg: 'var(--danger-soft)', border: 'var(--danger-border)' },
  F: { color: 'var(--danger)', bg: 'var(--danger-soft)', border: 'var(--danger-border)' },
};

export function WebAuditPanel({
  report,
  useBrowser,
  aiTriage,
  aiModels,
  selectedModel,
  onModelChange,
  onRunAi,
  aiLoading,
}: Props) {
  const [subTab, setSubTab] = useState<'overview' | 'findings' | 'qa' | 'js' | 'devtools' | 'insights'>('overview');
  const [sevFilter, setSevFilter] = useState('all');
  const [diagCatFilter, setDiagCatFilter] = useState('all');
  const [snipTab, setSnipTab] = useState<'nginx' | 'vercel_json' | 'express_helmet' | 'fastapi'>('nginx');
  const [chatHistory, setChatHistory] = useState<ChatMessage[]>([]);
  const [chatInput, setChatInput] = useState('');
  const [chatLoading, setChatLoading] = useState(false);
  const [chatMeta, setChatMeta] = useState<string | null>(null);
  const [chatErr, setChatErr] = useState<string | null>(null);

  const handleWebChat = async (promptText?: string) => {
    const text = (promptText ?? chatInput).trim();
    if (!text) return;
    const nextMsgs: ChatMessage[] = [...chatHistory, { role: 'user', content: text }];
    setChatHistory(nextMsgs);
    if (!promptText) setChatInput('');
    setChatLoading(true);
    setChatErr(null);
    try {
      const reply = await sendWebAuditChat(report, nextMsgs, selectedModel || undefined);
      setChatHistory([...nextMsgs, { role: 'assistant', content: reply.reply }]);
      setChatMeta(`${reply.provider}/${reply.model}`);
    } catch (err) {
      setChatErr(err instanceof Error ? err.message : 'Web copilot failed');
    } finally {
      setChatLoading(false);
    }
  };

  const grade = report.insights?.grade || 'C';
  const score = report.insights?.score ?? 0;
  const gstyle = GRADE_STYLE[grade] || GRADE_STYLE.C;
  const allApiEndpoints = Array.from(new Set((report.js_bundles || []).flatMap((b) => b.api_endpoints)));
  const filteredFindings = report.findings.filter((f) => sevFilter === 'all' || f.severity === sevFilter);
  const diagnostics = report.diagnostics || [];
  const filteredDiagnostics = diagnostics.filter((d) => diagCatFilter === 'all' || d.category === diagCatFilter);
  const assetChecks = report.asset_checks || [];
  const brokenAssetsCount = assetChecks.filter((a) => !a.ok).length;
  const qaCount = diagnostics.length + brokenAssetsCount;
  const devToolsIssueCount =
    report.console_errors.length +
    (report.console_warnings?.length || 0) +
    (report.page_errors?.length || 0) +
    report.failed_requests.length +
    (report.broken_images?.length || 0);

  const exportJson = () => {
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const u = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = u;
    a.download = 'sbomforge-web-audit.json';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(u);
  };

  return (
    <div className="space-y-4">
      <div className="panel rounded-[6px] p-4 space-y-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-start gap-3 min-w-0">
            <div
              className="flex h-12 w-12 shrink-0 flex-col items-center justify-center rounded-[6px] border font-mono"
              style={{ color: gstyle.color, backgroundColor: gstyle.bg, borderColor: gstyle.border }}
              title="Transparent deterministic security score"
            >
              <span className="text-lg font-bold leading-none">{grade}</span>
              <span className="tabular text-[10px] leading-tight">{score}</span>
            </div>
            <div className="min-w-0">
              <div className="truncate font-mono text-xs font-medium text-[var(--ink)]">{report.final_url}</div>
              <div className="mt-0.5 font-mono text-[11px] text-[var(--ink-muted)]">
                HTTP {report.status_code} · {report.checks_passed}/{report.checks_total} headers · {report.findings.length} finding(s) ·{' '}
                {(report.js_bundles || []).length} JS bundle(s) · {(report.detected_libs || []).length} lib(s)
              </div>
              {(report.tech_stack || []).length > 0 && (
                <div className="mt-2 flex flex-wrap gap-1.5">
                  {(report.tech_stack || []).map((t) => (
                    <span key={t.name} className="rounded-[3px] border border-[var(--border)] bg-[var(--surface-subtle)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--ink-secondary)]" title={t.evidence}>
                      {t.name}
                    </span>
                  ))}
                </div>
              )}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-1.5 shrink-0">
            <button type="button" onClick={exportJson} className="btn-secondary inline-flex h-7 items-center gap-1 rounded-[4px] px-2 font-mono text-[11px]">
              <Download className="h-3 w-3" /> JSON
            </button>
            <button type="button" onClick={() => void downloadWebAuditHtml(report.url, { useBrowser, aiTriage, model: selectedModel || undefined })} className="btn-secondary inline-flex h-7 items-center gap-1 rounded-[4px] px-2 font-mono text-[11px]">
              <Download className="h-3 w-3" /> HTML
            </button>
            <button type="button" onClick={() => void downloadWebAuditSarif(report.url, { useBrowser, aiTriage, model: selectedModel || undefined })} className="btn-secondary inline-flex h-7 items-center gap-1 rounded-[4px] px-2 font-mono text-[11px]">
              <Download className="h-3 w-3" /> SARIF
            </button>
          </div>
        </div>

        {report.tls && (report.tls.protocol || report.tls.error) && (
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-[var(--border)] pt-2.5 font-mono text-[11px] text-[var(--ink-secondary)]">
            <span className="inline-flex items-center gap-1 text-[var(--ink)]">
              <Lock className="h-3 w-3" style={{ color: report.tls.error ? 'var(--danger)' : 'var(--ok)' }} />
              {report.tls.protocol || 'TLS error'}
            </span>
            {report.tls.cipher && <span>{report.tls.cipher}</span>}
            {report.tls.days_remaining != null && (
              <span style={{ color: report.tls.days_remaining < 30 ? 'var(--warn)' : 'var(--ok)' }}>
                cert expires in {report.tls.days_remaining}d
              </span>
            )}
            {report.tls.issuer && <span className="truncate max-w-xs text-[var(--ink-muted)]" title={report.tls.issuer}>{report.tls.issuer}</span>}
            {report.tls.error && <span style={{ color: 'var(--danger)' }}>{report.tls.error}</span>}
          </div>
        )}

        {report.transport && (
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-[var(--border)] pt-2.5 font-mono text-[11px] text-[var(--ink-secondary)]">
            {report.transport.http_version && <span>{report.transport.http_version}</span>}
            {report.transport.ttfb_ms != null && (
              <span style={{ color: report.transport.ttfb_ms > 1500 ? 'var(--warn)' : 'var(--ink)' }}>
                TTFB {report.transport.ttfb_ms.toFixed(0)} ms
              </span>
            )}
            <span>{(report.transport.body_bytes / 1024).toFixed(1)} KB HTML</span>
            <span style={{ color: report.transport.content_encoding ? 'var(--ok)' : 'var(--ink-muted)' }}>
              {report.transport.content_encoding ? `encoding: ${report.transport.content_encoding}` : 'uncompressed'}
            </span>
            <span>{(report.redirect_chain || []).length > 1 ? `${(report.redirect_chain || []).length - 1} redirect(s)` : 'no redirects'}</span>
            {report.perf?.fcp_ms != null && <span>FCP {report.perf.fcp_ms} ms</span>}
            {brokenAssetsCount > 0 && <span style={{ color: 'var(--danger)' }}>{brokenAssetsCount} broken asset(s)</span>}
          </div>
        )}

        {report.browser_note && (
          <p className="border-t border-[var(--border)] pt-2 text-[11px] text-[var(--ink-muted)]">
            {report.browser_note}
          </p>
        )}
      </div>

      <div className="flex flex-wrap items-center gap-1 border-b border-[var(--border)]">
        {[
          { k: 'overview' as const, label: 'Headers & hygiene' },
          { k: 'findings' as const, label: `Findings (${report.findings.length})` },
          { k: 'qa' as const, label: `Errors & QA (${qaCount})` },
          { k: 'js' as const, label: `JS & libs (${(report.js_bundles || []).length}/${(report.detected_libs || []).length})` },
          { k: 'devtools' as const, label: `DevTools (${devToolsIssueCount})` },
          { k: 'insights' as const, label: 'AI insights & fixes' },
        ].map((t) => (
          <button
            key={t.k}
            type="button"
            onClick={() => setSubTab(t.k)}
            className={`relative h-9 px-3 text-xs font-medium transition-colors whitespace-nowrap ${
              subTab === t.k
                ? 'text-[var(--ink)] after:absolute after:bottom-0 after:left-0 after:right-0 after:h-[2px] after:bg-[var(--ink)]'
                : 'text-[var(--ink-muted)] hover:text-[var(--ink)]'
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {subTab === 'overview' && (
        <div className="space-y-4">
          <div className="panel overflow-x-auto rounded-[6px]">
            <table className="min-w-full divide-y divide-[var(--border)] text-left text-xs">
              <thead className="bg-[var(--surface-subtle)] font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">
                <tr>
                  <th className="px-4 py-2 font-medium">Header</th>
                  <th className="px-3 py-2 font-medium">Status</th>
                  <th className="px-3 py-2 font-medium">Detail</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border)]">
                {report.headers.map((h) => (
                  <tr key={h.header}>
                    <td className="whitespace-nowrap px-4 py-2 font-mono text-[11px]">{h.header}</td>
                    <td className="px-3 py-2 font-mono text-[11px] uppercase" style={{ color: h.status === 'pass' ? 'var(--ok)' : h.status === 'warn' ? 'var(--warn)' : 'var(--danger)' }}>
                      {h.status}
                    </td>
                    <td className="px-3 py-2 text-[var(--ink-secondary)]">
                      {h.detail}
                      {h.value && <div className="mt-0.5 truncate max-w-md font-mono text-[10px] text-[var(--ink-muted)]" title={h.value}>{h.value}</div>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {(report.csp_directives || []).length > 0 && (
            <div className="panel rounded-[6px] p-4 space-y-2 text-xs">
              <div className="font-mono text-[11px] uppercase tracking-wider text-[var(--ink-muted)]">CSP Directive Breakdown</div>
              <div className="grid gap-2 sm:grid-cols-2">
                {(report.csp_directives || []).map((d) => (
                  <div key={d.directive} className="rounded-[4px] border border-[var(--border)] bg-[var(--surface-subtle)] p-2">
                    <div className="flex items-center justify-between gap-2 font-mono text-[11px]">
                      <span className="font-medium text-[var(--ink)]">{d.directive}</span>
                      {d.issues.length > 0 && (
                        <span className="text-[10px]" style={{ color: 'var(--warn)' }}>{d.issues.join(', ')}</span>
                      )}
                    </div>
                    <div className="mt-0.5 truncate font-mono text-[10px] text-[var(--ink-muted)]">{d.values.join(' ')}</div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {(report.public_files || []).length > 0 && (
            <div className="panel rounded-[6px] p-4 space-y-2 text-xs">
              <div className="font-mono text-[11px] uppercase tracking-wider text-[var(--ink-muted)]">Public Metadata Files (RFC 9116 / SEO)</div>
              <div className="grid gap-2 sm:grid-cols-3">
                {(report.public_files || []).map((pf) => (
                  <div key={pf.path} className="rounded-[4px] border border-[var(--border)] p-2.5">
                    <div className="flex items-center justify-between font-mono text-[11px]">
                      <span className="font-medium">{pf.path}</span>
                      <span style={{ color: pf.present ? 'var(--ok)' : 'var(--ink-muted)' }}>{pf.present ? 'found' : 'absent'}</span>
                    </div>
                    <p className="mt-1 text-[11px] text-[var(--ink-secondary)]">{pf.detail}</p>
                    {pf.highlights.length > 0 && (
                      <div className="mt-1 space-y-0.5 font-mono text-[10px] text-[var(--ink-muted)]">
                        {pf.highlights.slice(0, 4).map((hl, i) => <div key={i} className="truncate">{hl}</div>)}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {(report.cookies_summary || []).length > 0 && (
            <div className="panel overflow-x-auto rounded-[6px]">
              <table className="min-w-full divide-y divide-[var(--border)] text-left text-xs">
                <thead className="bg-[var(--surface-subtle)] font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">
                  <tr>
                    <th className="px-4 py-2 font-medium">Cookie (values omitted)</th>
                    <th className="px-3 py-2 font-medium">Secure</th>
                    <th className="px-3 py-2 font-medium">HttpOnly</th>
                    <th className="px-3 py-2 font-medium">SameSite</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border)] font-mono text-[11px]">
                  {(report.cookies_summary || []).map((c) => (
                    <tr key={`${c.name}-${c.domain}`}>
                      <td className="px-4 py-2">{c.name}</td>
                      <td className="px-3 py-2" style={{ color: c.secure ? 'var(--ok)' : 'var(--danger)' }}>{String(c.secure)}</td>
                      <td className="px-3 py-2" style={{ color: c.http_only ? 'var(--ok)' : 'var(--warn)' }}>{String(c.http_only)}</td>
                      <td className="px-3 py-2">{c.same_site || 'unset'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {subTab === 'findings' && (
        <div className="space-y-3">
          <div className="flex justify-end">
            <select aria-label="Filter web findings by severity" value={sevFilter} onChange={(e) => setSevFilter(e.target.value)} className="input-field h-7 rounded-[4px] px-2 text-xs">
              <option value="all">All severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>
          <div className="panel overflow-hidden rounded-[6px]">
            <ul className="divide-y divide-[var(--border)] text-xs">
              {filteredFindings.length === 0 ? (
                <li className="px-4 py-8 text-center text-[var(--ink-muted)]">No findings match the current filter.</li>
              ) : (
                filteredFindings.map((wf) => (
                  <li key={wf.id} className="space-y-1 px-4 py-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-[11px] font-medium uppercase" style={{ color: wf.severity === 'critical' || wf.severity === 'high' ? 'var(--danger)' : wf.severity === 'medium' ? 'var(--warn)' : 'var(--ink-muted)' }}>
                        [{wf.severity}]
                      </span>
                      <span className="font-medium text-[var(--ink)]">{wf.title}</span>
                      <span className="font-mono text-[10px] text-[var(--ink-muted)]">{wf.rule_id}</span>
                      {wf.cwe && <span className="font-mono text-[10px] text-[var(--ink-muted)]">{wf.cwe}</span>}
                    </div>
                    <p className="text-[var(--ink-secondary)]">{wf.remediation}</p>
                    {wf.snippet && (
                      <code className="block truncate rounded bg-[var(--surface-subtle)] px-2 py-1 font-mono text-[10px] text-[var(--ink-muted)]">
                        {wf.snippet}
                      </code>
                    )}
                  </li>
                ))
              )}
            </ul>
          </div>
        </div>
      )}

      {subTab === 'qa' && (
        <div className="space-y-4 text-xs">
          {(report.redirect_chain || []).length > 0 && (
            <div className="panel overflow-x-auto rounded-[6px]">
              <div className="border-b border-[var(--border)] bg-[var(--surface-subtle)] px-4 py-2 font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">
                Transport &amp; redirect chain ({(report.redirect_chain || []).length} hop(s))
              </div>
              <table className="min-w-full divide-y divide-[var(--border)] text-left font-mono text-[11px]">
                <tbody className="divide-y divide-[var(--border)]">
                  {(report.redirect_chain || []).map((hop, i) => (
                    <tr key={`${hop.url}-${i}`}>
                      <td className="w-14 px-4 py-2 text-[var(--ink-muted)]">#{i + 1}</td>
                      <td className="w-16 px-3 py-2 font-medium" style={{ color: hop.status_code >= 400 ? 'var(--danger)' : hop.status_code >= 300 ? 'var(--warn)' : 'var(--ok)' }}>
                        {hop.status_code}
                      </td>
                      <td className="max-w-md truncate px-3 py-2 text-[var(--ink)]" title={hop.url}>{hop.url}</td>
                      <td className="tabular whitespace-nowrap px-3 py-2 text-right text-[var(--ink-muted)]">
                        {hop.elapsed_ms != null ? `${hop.elapsed_ms.toFixed(0)} ms` : '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {report.transport && (
                <div className="flex flex-wrap gap-x-5 gap-y-1 border-t border-[var(--border)] px-4 py-2 font-mono text-[10px] text-[var(--ink-muted)]">
                  <span>content-type: {report.transport.content_type || 'none'}</span>
                  <span>charset: {report.transport.charset_declared ? 'declared' : 'missing'}</span>
                  <span>etag: {report.transport.etag_present ? 'yes' : 'no'}</span>
                  <span className="truncate max-w-sm" title={report.transport.cache_control || ''}>cache-control: {report.transport.cache_control || 'unset'}</span>
                </div>
              )}
            </div>
          )}

          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="font-mono text-[11px] uppercase tracking-wider text-[var(--ink-muted)]">
                HTML, DOM, Accessibility &amp; SEO Diagnostics ({filteredDiagnostics.length})
              </div>
              <select
                aria-label="Filter diagnostics by category"
                value={diagCatFilter}
                onChange={(e) => setDiagCatFilter(e.target.value)}
                className="input-field h-7 rounded-[4px] px-2 text-xs"
              >
                <option value="all">All categories</option>
                <option value="debug">Error/debug leaks</option>
                <option value="dom">DOM &amp; bugs</option>
                <option value="html">HTML validity</option>
                <option value="a11y">Accessibility</option>
                <option value="seo">SEO &amp; meta</option>
                <option value="perf">Performance</option>
              </select>
            </div>
            <div className="panel overflow-x-auto rounded-[6px]">
              <table className="min-w-full divide-y divide-[var(--border)] text-left text-xs">
                <thead className="bg-[var(--surface-subtle)] font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">
                  <tr>
                    <th className="px-4 py-2 font-medium">Code</th>
                    <th className="px-3 py-2 font-medium">Category</th>
                    <th className="px-3 py-2 font-medium">Severity</th>
                    <th className="px-3 py-2 font-medium">Issue &amp; fix</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border)]">
                  {filteredDiagnostics.length === 0 ? (
                    <tr>
                      <td colSpan={4} className="px-4 py-6 text-center text-[var(--ink-muted)]">
                        No HTML, DOM, accessibility, or SEO issues matched.
                      </td>
                    </tr>
                  ) : (
                    filteredDiagnostics.map((d, i) => (
                      <tr key={`${d.code}-${i}`} className="align-top">
                        <td className="whitespace-nowrap px-4 py-2 font-mono text-[11px] font-medium text-[var(--ink)]">
                          {d.code}{d.line ? `:${d.line}` : ''}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2 font-mono text-[10px] uppercase text-[var(--ink-muted)]">{d.category}</td>
                        <td className="whitespace-nowrap px-3 py-2 font-mono text-[10px] uppercase" style={{ color: d.severity === 'high' ? 'var(--danger)' : d.severity === 'medium' ? 'var(--warn)' : 'var(--ink-secondary)' }}>
                          {d.severity}
                        </td>
                        <td className="px-3 py-2 space-y-0.5">
                          <div className="text-[var(--ink)]">{d.message}</div>
                          {d.element && <code className="block max-w-md truncate rounded bg-[var(--surface-subtle)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--ink-muted)]">{d.element}</code>}
                          {d.fix && <div className="text-[11px] text-[var(--ink-secondary)]">Fix: {d.fix}</div>}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>

          <div className="panel overflow-x-auto rounded-[6px]">
            <div className="border-b border-[var(--border)] bg-[var(--surface-subtle)] px-4 py-2 font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">
              Links, Assets, Manifest &amp; Source-Maps ({assetChecks.length} checked · {brokenAssetsCount} issue(s))
            </div>
            <table className="min-w-full divide-y divide-[var(--border)] text-left text-xs">
              <thead className="bg-[var(--surface-subtle)]/50 font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">
                <tr>
                  <th className="px-4 py-2 font-medium">Kind</th>
                  <th className="px-3 py-2 font-medium">Status</th>
                  <th className="px-3 py-2 font-medium">URL</th>
                  <th className="px-3 py-2 font-medium">Result</th>
                  <th className="px-3 py-2 font-medium">Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border)]">
                {assetChecks.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-4 py-6 text-center text-[var(--ink-muted)]">
                      No referenced assets, links, or source maps were queued for inspection.
                    </td>
                  </tr>
                ) : (
                  assetChecks.map((ac, idx) => (
                    <tr key={`${ac.url}-${idx}`}>
                      <td className="whitespace-nowrap px-4 py-2 font-mono text-[10px] uppercase text-[var(--ink-muted)]">{ac.kind}</td>
                      <td className="tabular whitespace-nowrap px-3 py-2 font-mono text-[11px] font-medium" style={{ color: ac.ok ? 'var(--ok)' : 'var(--danger)' }}>
                        {ac.status_code ?? 'ERR'}
                      </td>
                      <td className="max-w-xs truncate px-3 py-2 font-mono text-[11px] text-[var(--ink)]" title={ac.url}>{ac.url}</td>
                      <td className="px-3 py-2 text-[11px]" style={{ color: ac.ok ? 'var(--ink-secondary)' : 'var(--danger)' }}>
                        {ac.issue || ac.content_type || 'OK'}
                      </td>
                      <td className="tabular whitespace-nowrap px-3 py-2 font-mono text-[10px] text-[var(--ink-muted)]">
                        {ac.elapsed_ms != null ? `${ac.elapsed_ms.toFixed(0)} ms` : '—'}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {subTab === 'js' && (
        <div className="space-y-4 text-xs">
          <div className="panel rounded-[6px] p-4 space-y-2">
            <div className="font-mono text-[11px] uppercase tracking-wider text-[var(--ink-muted)]">
              Detected Client Libraries &amp; OSV Check ({(report.detected_libs || []).length})
            </div>
            {(report.detected_libs || []).length === 0 ? (
              <p className="text-[var(--ink-muted)]">No versioned CDN/npm script libraries detected in HTML.</p>
            ) : (
              <ul className="divide-y divide-[var(--border)]">
                {(report.detected_libs || []).map((lib) => (
                  <li key={lib.purl} className="flex flex-wrap items-center justify-between gap-2 py-2">
                    <div>
                      <span className="font-mono font-medium">{lib.name}@{lib.version}</span>
                      <span className="ml-2 font-mono text-[10px] text-[var(--ink-muted)]">{lib.purl}</span>
                    </div>
                    {lib.vuln_count > 0 ? (
                      <span className="inline-flex items-center gap-1 rounded-[3px] border px-1.5 py-0.5 font-mono text-[10px]" style={{ borderColor: 'var(--danger-border)', backgroundColor: 'var(--danger-soft)', color: 'var(--danger)' }}>
                        <ShieldAlert className="h-3 w-3" /> {lib.vuln_count} CVE(s)
                      </span>
                    ) : (
                      <span className="font-mono text-[10px]" style={{ color: 'var(--ok)' }}>0 matched</span>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="panel rounded-[6px] p-4 space-y-2">
            <div className="font-mono text-[11px] uppercase tracking-wider text-[var(--ink-muted)]">
              Same-Origin JS Bundles Analyzed ({(report.js_bundles || []).length})
            </div>
            {(report.js_bundles || []).length === 0 ? (
              <p className="text-[var(--ink-muted)]">No same-origin external script bundles fetched.</p>
            ) : (
              <ul className="divide-y divide-[var(--border)]">
                {(report.js_bundles || []).map((b) => (
                  <li key={b.url} className="space-y-1 py-2.5">
                    <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px]">
                      <span className="truncate font-medium text-[var(--ink)]">{b.url}</span>
                      <span className="text-[var(--ink-muted)]">{(b.size_bytes / 1024).toFixed(1)} KB · sha256:{b.sha256.slice(0, 10)}</span>
                    </div>
                    <div className="font-mono text-[10px] text-[var(--ink-secondary)]">
                      sinks: {b.sinks_found.join(', ') || 'none'} · redacted secrets: {b.secrets_redacted} · source map: {b.source_map_hint || 'none'}
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>

          {allApiEndpoints.length > 0 && (
            <div className="panel rounded-[6px] p-4 space-y-2">
              <div className="font-mono text-[11px] uppercase tracking-wider text-[var(--ink-muted)]">
                API Routes Referenced in Client JS ({allApiEndpoints.length})
              </div>
              <div className="flex flex-wrap gap-1.5 font-mono text-[10px]">
                {allApiEndpoints.map((ep) => (
                  <span key={ep} className="rounded bg-[var(--surface-subtle)] px-2 py-0.5 text-[var(--ink-secondary)]">{ep}</span>
                ))}
              </div>
            </div>
          )}

          {(report.third_party_origins || []).length > 0 && (
            <div className="panel rounded-[6px] p-4 space-y-2">
              <div className="font-mono text-[11px] uppercase tracking-wider text-[var(--ink-muted)]">External Origins Loaded</div>
              <div className="flex flex-wrap gap-1.5 font-mono text-[10px]">
                {(report.third_party_origins || []).map((o) => (
                  <span key={o} className="rounded border border-[var(--border)] px-2 py-0.5 text-[var(--ink-secondary)]">{o}</span>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {subTab === 'devtools' && (
        <div className="panel rounded-[6px] p-4 space-y-3 text-xs">
          {report.browser_checked ? (
            <>
              <div className="grid gap-2 border-b border-[var(--border)] pb-3 font-mono text-[11px] text-[var(--ink-secondary)] sm:grid-cols-4">
                <div>engine: <span className="text-[var(--ink)]">{report.browser_engine}</span></div>
                <div>load: <span className="tabular text-[var(--ink)]">{report.load_ms?.toFixed(0)} ms</span></div>
                <div>title: <span className="text-[var(--ink)]">{report.page_title || '—'}</span></div>
                <div className="truncate" title={report.rendered_html_sha256 || ''}>sha: <span className="text-[var(--ink)]">{report.rendered_html_sha256?.slice(0, 12) || '—'}</span></div>
              </div>
              {report.perf && (
                <div className="grid gap-2 border-b border-[var(--border)] pb-3 font-mono text-[11px] text-[var(--ink-secondary)] sm:grid-cols-5">
                  <div>FCP: <span className="tabular text-[var(--ink)]">{report.perf.fcp_ms != null ? `${report.perf.fcp_ms} ms` : '—'}</span></div>
                  <div>DCL: <span className="tabular text-[var(--ink)]">{report.perf.dom_content_loaded_ms != null ? `${report.perf.dom_content_loaded_ms} ms` : '—'}</span></div>
                  <div>DOM: <span className="tabular text-[var(--ink)]">{report.perf.dom_nodes ?? '—'} nodes</span></div>
                  <div>size: <span className="tabular text-[var(--ink)]">{report.perf.transfer_kb != null ? `${report.perf.transfer_kb} KB` : '—'}</span></div>
                  <div style={{ color: report.perf.mobile_overflow_px > 4 || report.perf.desktop_overflow_px > 4 ? 'var(--warn)' : 'var(--ok)' }}>
                    overflow: {report.perf.desktop_overflow_px}px / {report.perf.mobile_overflow_px}px mob
                  </div>
                </div>
              )}
              {(report.dom_duplicate_ids || []).length > 0 && (
                <div className="font-mono text-[11px]" style={{ color: 'var(--warn)' }}>[dup-id] {(report.dom_duplicate_ids || []).join(', ')}</div>
              )}
              {(report.empty_buttons_count || 0) > 0 && (
                <div className="font-mono text-[11px]" style={{ color: 'var(--warn)' }}>[a11y] {report.empty_buttons_count} button(s) without text or aria-label</div>
              )}
              {report.perf?.blank_page && (
                <div className="font-mono text-[11px]" style={{ color: 'var(--danger)' }}>[blank-page] Rendered body text &lt; 20 chars — possible SPA crash.</div>
              )}
            </>
          ) : (
            <p className="text-[var(--ink-muted)]">
              Headless Chrome DevTools did not run in this container. Run <code className="font-mono">sbomforge audit-url {report.url} --browser</code> on the host to drive system Chrome directly (adds console warnings, broken images, FCP/DOM timing, and mobile overflow checks).
            </p>
          )}
          {(report.page_errors || []).map((e, i) => <div key={`pe-${i}`} className="font-mono text-[11px]" style={{ color: 'var(--danger)' }}>[pageerror] {e}</div>)}
          {report.console_errors.map((e, i) => <div key={`ce-${i}`} className="font-mono text-[11px]" style={{ color: 'var(--warn)' }}>[console-error] {e}</div>)}
          {(report.console_warnings || []).map((e, i) => <div key={`cw-${i}`} className="font-mono text-[11px] text-[var(--ink-secondary)]">[console-warn] {e}</div>)}
          {(report.broken_images || []).map((e, i) => <div key={`bi-${i}`} className="font-mono text-[11px]" style={{ color: 'var(--danger)' }}>[broken-img] {e}</div>)}
          {report.failed_requests.map((e, i) => <div key={`fr-${i}`} className="font-mono text-[11px] text-[var(--ink-secondary)]">[network] {e}</div>)}
          {(report.mixed_content_requests || []).map((e, i) => <div key={`mc-${i}`} className="font-mono text-[11px]" style={{ color: 'var(--warn)' }}>[mixed] {e}</div>)}
          {(report.storage_keys_flagged || []).length > 0 && (
            <div className="font-mono text-[11px] text-[var(--ink-muted)]">[storage keys] {(report.storage_keys_flagged || []).join(', ')}</div>
          )}
          {report.browser_checked &&
            (report.page_errors?.length || 0) === 0 &&
            report.console_errors.length === 0 &&
            (report.console_warnings?.length || 0) === 0 &&
            (report.broken_images?.length || 0) === 0 &&
            report.failed_requests.length === 0 && (
              <p className="font-mono text-[11px]" style={{ color: 'var(--ok)' }}>Zero console errors, warnings, broken images, JS exceptions, or failed requests captured.</p>
          )}
        </div>
      )}

      {subTab === 'insights' && (
        <div className="space-y-4 text-xs">
          <div className="panel flex flex-wrap items-center justify-between gap-3 rounded-[6px] p-4">
            <div className="space-y-0.5">
              <div className="inline-flex items-center gap-1.5 font-medium text-[var(--ink)]">
                <Sparkles className="h-3.5 w-3.5 text-[var(--accent)]" /> AI Web Security Insights
              </div>
              <p className="text-[var(--ink-muted)]">Analyzes headers, TLS, CSP directives, JS bundles, detected libraries/CVEs, and DevTools signals.</p>
            </div>
            <div className="flex items-center gap-2">
              {aiModels.length > 0 && (
                <select aria-label="Select AI model" value={selectedModel} onChange={(e) => onModelChange(e.target.value)} className="input-field h-8 rounded-[4px] px-2 font-mono text-[11px]">
                  {aiModels.map((m) => <option key={m} value={m}>{m}</option>)}
                </select>
              )}
              <button type="button" onClick={onRunAi} disabled={aiLoading} className="btn-primary inline-flex h-8 items-center gap-1.5 rounded-[4px] px-3 text-xs font-medium disabled:opacity-60">
                {aiLoading && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                {report.ai_triage ? 'Refresh AI insights' : 'Generate AI insights'}
              </button>
            </div>
          </div>

          {report.ai_triage && (
            <div className="panel rounded-[6px] p-4 space-y-2">
              <div className="font-mono text-[11px] text-[var(--ink-muted)]">
                engine: <strong className="text-[var(--ink)]">{report.ai_triage.provider}</strong> / {report.ai_triage.model}
              </div>
              <p className="leading-relaxed text-[var(--ink)]">{report.ai_triage.overview}</p>
              {report.ai_triage.note && <p className="text-[11px] text-[var(--ink-muted)]">{report.ai_triage.note}</p>}
            </div>
          )}

          {report.insights && (
            <>
              {report.insights.deductions.length > 0 && (
                <div className="panel rounded-[6px] p-4 space-y-2">
                  <div className="font-mono text-[11px] uppercase tracking-wider text-[var(--ink-muted)]">
                    Score Breakdown ({report.insights.score}/100 · Grade {report.insights.grade})
                  </div>
                  <ul className="divide-y divide-[var(--border)]">
                    {report.insights.deductions.map((d, i) => (
                      <li key={i} className="flex items-center justify-between py-1.5">
                        <span className="text-[var(--ink-secondary)]">{d.reason}</span>
                        <span className="tabular font-mono font-medium" style={{ color: 'var(--danger)' }}>{d.points}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              <div className="grid gap-4 md:grid-cols-3">
                {[
                  { title: 'Quick wins', items: report.insights.quick_wins },
                  { title: 'Short-term', items: report.insights.short_term },
                  { title: 'Architectural', items: report.insights.architectural },
                ].map((col) => (
                  <div key={col.title} className="panel rounded-[6px] p-3.5 space-y-1.5">
                    <div className="font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">{col.title}</div>
                    <ul className="space-y-1 text-[var(--ink-secondary)]">
                      {col.items.map((it, idx) => <li key={idx}>• {it}</li>)}
                      {col.items.length === 0 && <li className="text-[var(--ink-muted)]">None needed.</li>}
                    </ul>
                  </div>
                ))}
              </div>

              <div className="overflow-hidden rounded-[6px] border border-[var(--border-strong)] bg-[var(--code-bg)] text-[var(--code-ink)]">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/10 px-3 py-2">
                  <div className="flex items-center gap-1 font-mono text-[11px]">
                    {([
                      ['nginx', 'Nginx'],
                      ['vercel_json', 'Vercel'],
                      ['express_helmet', 'Express'],
                      ['fastapi', 'FastAPI'],
                    ] as const).map(([k, lbl]) => (
                      <button
                        key={k}
                        type="button"
                        onClick={() => setSnipTab(k)}
                        className={`rounded px-2 py-0.5 ${snipTab === k ? 'bg-white/15 text-white' : 'text-white/60 hover:text-white'}`}
                      >
                        {lbl}
                      </button>
                    ))}
                  </div>
                  <CopyButton
                    text={report.insights.snippets[snipTab]}
                    label="Copy fix"
                    className="!border-white/15 !bg-white/5 !text-white/80 hover:!border-white/30 hover:!text-white"
                  />
                </div>
                <pre className="overflow-x-auto whitespace-pre-wrap break-words p-3.5 text-[11px] leading-relaxed">{report.insights.snippets[snipTab]}</pre>
              </div>
            </>
          )}

          <div className="panel space-y-3 rounded-[6px] p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="space-y-0.5">
                <div className="font-medium text-[var(--ink)]">Web security copilot</div>
                <p className="text-[var(--ink-muted)]">Q&amp;A strictly over this website&rsquo;s headers, TLS, CSP, JS bundles, CVEs, and DevTools findings.</p>
              </div>
              {chatMeta && <span className="font-mono text-[10px] text-[var(--ink-muted)]">{chatMeta}</span>}
            </div>
            <div className="flex flex-wrap gap-1.5">
              {[
                'Write a strict CSP',
                'Fix TLS/cookie gaps',
                'Fix HTML, SEO & broken asset errors',
                'Explain JS bundle risks',
              ].map((q) => (
                <button
                  key={q}
                  type="button"
                  disabled={chatLoading}
                  onClick={() => void handleWebChat(q)}
                  className="btn-secondary rounded-[4px] px-2.5 py-1 text-[11px] disabled:opacity-60"
                >
                  {q}
                </button>
              ))}
            </div>
            {chatHistory.length > 0 && (
              <div className="max-h-72 space-y-2 overflow-y-auto rounded-[4px] border border-[var(--border)] bg-[var(--surface-subtle)] p-3">
                {chatHistory.map((msg, i) => (
                  <div
                    key={i}
                    className={`rounded-[4px] px-3 py-2 ${
                      msg.role === 'user'
                        ? 'ml-8 bg-[var(--accent-soft)] text-[var(--ink)]'
                        : 'mr-4 border border-[var(--border)] bg-[var(--surface)] text-[var(--ink-secondary)]'
                    }`}
                  >
                    <div className="mb-0.5 font-mono text-[9px] uppercase tracking-wider text-[var(--ink-muted)]">
                      {msg.role}
                    </div>
                    <div className="whitespace-pre-wrap leading-relaxed">{msg.content}</div>
                  </div>
                ))}
              </div>
            )}
            {chatErr && (
              <div
                role="alert"
                className="rounded-[4px] border px-3 py-2 text-xs"
                style={{ borderColor: 'var(--danger-border)', backgroundColor: 'var(--danger-soft)', color: 'var(--danger)' }}
              >
                {chatErr}
              </div>
            )}
            <form
              className="flex gap-2"
              onSubmit={(e) => {
                e.preventDefault();
                void handleWebChat();
              }}
            >
              <input
                type="text"
                value={chatInput}
                onChange={(e) => setChatInput(e.target.value)}
                placeholder="Ask about CSP, TLS, headers, JS sinks, or hardening..."
                className="input-field h-8 flex-1 rounded-[4px] px-3 text-xs"
              />
              <button
                type="submit"
                disabled={chatLoading || !chatInput.trim()}
                className="btn-primary inline-flex h-8 items-center gap-1.5 rounded-[4px] px-3.5 text-xs font-medium disabled:opacity-60"
              >
                {chatLoading && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                Ask
              </button>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
