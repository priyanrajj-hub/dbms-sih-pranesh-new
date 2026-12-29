import { useEffect, useRef, useState, type DragEvent, type FormEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import { AlertCircle, CheckCircle2, Download, FileArchive, GitBranch, Globe, Loader2, Upload } from 'lucide-react';
import { AUTH_CHANGE_EVENT, ApiError, downloadWebAuditHtml, fetchHealth, openApiKeyModal, runWebAudit, streamScanEvents, submitScan, type WebAuditReport } from '../api';

interface StageEvent {
  stage: string;
  message: string;
}

export function NewScanPage() {
  const navigate = useNavigate();
  const [mode, setMode] = useState<'zip' | 'git' | 'web'>('zip');
  const [file, setFile] = useState<File | null>(null);
  const [gitUrl, setGitUrl] = useState('');
  const [webUrl, setWebUrl] = useState('');
  const [webAudit, setWebAudit] = useState<WebAuditReport | null>(null);
  const [useBrowser, setUseBrowser] = useState(true);
  const [webAiTriage, setWebAiTriage] = useState(false);
  const [browserAvailable, setBrowserAvailable] = useState(false);
  const [browserEngine, setBrowserEngine] = useState<string | null>(null);
  const [checkVulns, setCheckVulns] = useState(false);
  const [deepAi, setDeepAi] = useState(false);
  const [aiModelLabel, setAiModelLabel] = useState<string | null>(null);
  const [offline, setOffline] = useState(false);
  const [failOn, setFailOn] = useState<string>('');
  const [dragging, setDragging] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [authError, setAuthError] = useState(false);
  const [events, setEvents] = useState<StageEvent[]>([]);
  const [serverless, setServerless] = useState(false);
  const [gitAvailable, setGitAvailable] = useState(true);
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    const onAuth = () => {
      setAuthError(false);
      setError((prev) => (prev?.startsWith('Unauthorized (401)') ? null : prev));
    };
    window.addEventListener(AUTH_CHANGE_EVENT, onAuth);
    return () => window.removeEventListener(AUTH_CHANGE_EVENT, onAuth);
  }, []);

  useEffect(() => {
    let cancelled = false;
    fetchHealth()
      .then((h) => {
        if (!cancelled) {
          setServerless(Boolean(h.serverless));
          if (h.git_available === false) setGitAvailable(false);
          setBrowserAvailable(Boolean(h.browser_available));
          setBrowserEngine(h.browser_engine || null);
          setAiModelLabel(h.ai_configured ? `${h.ai_provider}/${h.ai_model}` : null);
        }
      })
      .catch(() => {
        // leave defaults
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragging(false);
    const dropped = e.dataTransfer.files?.[0];
    if (dropped) {
      setFile(dropped);
      setMode('zip');
      setError(null);
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setAuthError(false);
    setEvents([]);
    setWebAudit(null);
    if (mode === 'web') {
      if (!webUrl.trim().startsWith('https://')) {
        setError('Provide a public https:// website URL to audit.');
        return;
      }
      setSubmitting(true);
      try {
        setWebAudit(await runWebAudit(webUrl.trim(), { useBrowser, aiTriage: webAiTriage }));
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) {
          setAuthError(true);
          setError('Unauthorized (401). Enter SBOMFORGE_API_KEY to run audits.');
        } else if (err instanceof Error) {
          setError(err.message);
        }
      } finally {
        setSubmitting(false);
      }
      return;
    }
    if (mode === 'zip' && !file) {
      setError('Select or drop a .zip archive of your repository.');
      return;
    }
    if (mode === 'git' && !gitUrl.trim().startsWith('https://')) {
      setError('Provide a public https:// repository URL.');
      return;
    }

    const form = new FormData();
    if (mode === 'zip' && file) {
      form.append('file', file);
    } else {
      form.append('git_url', gitUrl.trim());
    }
    form.append('check_vulns', String(checkVulns));
    form.append('deep_ai', String(deepAi));
    form.append('offline', String(offline));
    if (failOn) form.append('fail_on', failOn);
    form.append('async_scan', serverless ? 'false' : 'true');

    setSubmitting(true);
    try {
      if (serverless) {
        setEvents([
          { stage: 'queued', message: 'Submitting scan to serverless API' },
          { stage: 'scanning', message: 'Parsing manifests, AST imports, vendored files, and optional OSV lookup' },
        ]);
        const { id } = await submitScan(form);
        setEvents((prev) => [...prev, { stage: 'completed', message: `Scan ${id.slice(0, 8)} completed` }]);
        navigate(`/scans/${id}`);
        return;
      }

      const { id } = await submitScan(form);
      setEvents([{ stage: 'queued', message: `Scan ${id.slice(0, 8)} queued` }]);

      abortRef.current?.abort();
      const ctrl = new AbortController();
      abortRef.current = ctrl;

      let completed = false;
      await streamScanEvents(
        id,
        (ev) => {
          setEvents((prev) => [...prev, ev]);
          if (ev.stage === 'completed') {
            completed = true;
          } else if (ev.stage === 'failed') {
            setError(ev.message);
          }
        },
        ctrl.signal,
      );
      if (completed) {
        navigate(`/scans/${id}`);
      }
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setAuthError(true);
        setError('Unauthorized (401). Enter SBOMFORGE_API_KEY to run scans.');
      } else if (err instanceof Error && err.name !== 'AbortError') {
        setError(err.message);
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="border-b border-[var(--border)] pb-4">
        <h1 className="text-2xl font-semibold tracking-tight">New scan</h1>
        <p className="mt-1 text-[13px] text-[var(--ink-secondary)]">
          Upload a repository archive or pass a public HTTPS git URL. Uploaded code is never executed.
        </p>
      </div>

      <div className="grid gap-8 lg:grid-cols-12 lg:items-start">
        <div className="space-y-5 lg:col-span-8">
          <form onSubmit={handleSubmit} className="panel rounded-[6px] overflow-hidden">
            <div role="tablist" aria-label="Scan source" className="flex border-b border-[var(--border)] bg-[var(--surface-subtle)] px-4">
              <button
                type="button"
                role="tab"
                aria-selected={mode === 'zip'}
                onClick={() => setMode('zip')}
                className={`relative inline-flex h-10 items-center gap-1.5 px-3 text-[13px] font-medium transition-colors ${
                  mode === 'zip'
                    ? 'text-[var(--ink)] after:absolute after:bottom-0 after:left-0 after:right-0 after:h-[2px] after:bg-[var(--ink)]'
                    : 'text-[var(--ink-muted)] hover:text-[var(--ink)]'
                }`}
              >
                <FileArchive className="h-3.5 w-3.5" aria-hidden="true" />
                ZIP archive
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={mode === 'git'}
                onClick={() => setMode('git')}
                className={`relative inline-flex h-10 items-center gap-1.5 px-3 text-[13px] font-medium transition-colors ${
                  mode === 'git'
                    ? 'text-[var(--ink)] after:absolute after:bottom-0 after:left-0 after:right-0 after:h-[2px] after:bg-[var(--ink)]'
                    : 'text-[var(--ink-muted)] hover:text-[var(--ink)]'
                }`}
              >
                <GitBranch className="h-3.5 w-3.5" aria-hidden="true" />
                Public git URL
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={mode === 'web'}
                onClick={() => setMode('web')}
                className={`relative inline-flex h-10 items-center gap-1.5 px-3 text-[13px] font-medium transition-colors ${
                  mode === 'web'
                    ? 'text-[var(--ink)] after:absolute after:bottom-0 after:left-0 after:right-0 after:h-[2px] after:bg-[var(--ink)]'
                    : 'text-[var(--ink-muted)] hover:text-[var(--ink)]'
                }`}
              >
                <Globe className="h-3.5 w-3.5" aria-hidden="true" />
                Web URL audit
              </button>
            </div>

            <div className="space-y-6 p-5 sm:p-6">
              {mode === 'zip' ? (
                <div
                  onDragOver={(e) => {
                    e.preventDefault();
                    setDragging(true);
                  }}
                  onDragLeave={() => setDragging(false)}
                  onDrop={handleDrop}
                  className="flex flex-col items-center justify-center rounded-[4px] border border-dashed px-6 py-10 text-center transition-colors"
                  style={{
                    borderColor: dragging ? 'var(--accent)' : 'var(--border-strong)',
                    backgroundColor: dragging ? 'var(--accent-soft)' : 'var(--bg)',
                  }}
                >
                  <Upload className="h-5 w-5 text-[var(--ink-muted)]" aria-hidden="true" />
                  <p className="mt-2.5 text-[13px] font-medium">
                    {file ? file.name : 'Drop a project .zip archive here'}
                  </p>
                  <p className="mt-1 font-mono text-[11px] text-[var(--ink-muted)]">
                    {file
                      ? `${(file.size / 1024).toFixed(1)} KB selected`
                      : serverless
                        ? 'max 4.5 MB on serverless host (50 MB on Docker Compose)'
                        : 'max 50 MB compressed / 200 MB uncompressed'}
                  </p>
                  <label className="btn-secondary mt-4 cursor-pointer rounded-[4px] px-3.5 py-1.5 text-xs font-medium">
                    Browse archive
                    <input
                      type="file"
                      accept=".zip,application/zip"
                      className="sr-only"
                      onChange={(e) => {
                        setFile(e.target.files?.[0] || null);
                        setError(null);
                      }}
                    />
                  </label>
                </div>
              ) : mode === 'web' ? (
                <div className="space-y-2">
                  <label htmlFor="web-url-input" className="block text-[11px] font-medium uppercase tracking-wider text-[var(--ink-muted)]">
                    Public Website HTTPS URL (Passive Audit)
                  </label>
                  <input
                    id="web-url-input"
                    type="url"
                    value={webUrl}
                    onChange={(e) => setWebUrl(e.target.value)}
                    placeholder="https://example.com"
                    className="input-field w-full rounded-[4px] px-3 py-2 font-mono text-[13px]"
                  />
                  <p className="text-xs text-[var(--ink-muted)]">
                    Read-only defensive inspection: security headers (HSTS, CSP, XFO, XCTO, Referrer/Permissions-Policy), cookie flags, CORS, SRI, mixed content, redacted client secrets, and optional headless Chrome DevTools capture. Zero exploit payloads or fuzzing.
                  </p>
                  <div className="flex flex-wrap gap-5 border-t border-[var(--border)] pt-3">
                    <label className="flex cursor-pointer items-start gap-2 text-xs">
                      <input
                        type="checkbox"
                        checked={useBrowser}
                        onChange={(e) => setUseBrowser(e.target.checked)}
                        className="mt-0.5 h-3.5 w-3.5 accent-[var(--ink)]"
                      />
                      <span>
                        <span className="font-medium text-[var(--ink)]">Chrome DevTools capture</span>
                        <span className="block text-[11px] text-[var(--ink-muted)]">
                          {browserAvailable ? `Ready (${browserEngine})` : 'Unavailable on this host (passive HTTP only)'}
                        </span>
                      </span>
                    </label>
                    <label className="flex cursor-pointer items-start gap-2 text-xs">
                      <input
                        type="checkbox"
                        checked={webAiTriage}
                        onChange={(e) => setWebAiTriage(e.target.checked)}
                        className="mt-0.5 h-3.5 w-3.5 accent-[var(--ink)]"
                      />
                      <span>
                        <span className="font-medium text-[var(--ink)]">AI triage findings</span>
                        <span className="block text-[11px] text-[var(--ink-muted)]">
                          Ollama / rule fallback prioritization
                        </span>
                      </span>
                    </label>
                  </div>
                </div>
              ) : (
                <div className="space-y-2">
                  <label htmlFor="git-url-input" className="block text-[11px] font-medium uppercase tracking-wider text-[var(--ink-muted)]">
                    Repository HTTPS URL
                  </label>
                  <input
                    id="git-url-input"
                    type="url"
                    value={gitUrl}
                    onChange={(e) => setGitUrl(e.target.value)}
                    placeholder="https://github.com/org/repo.git"
                    className="input-field w-full rounded-[4px] px-3 py-2 font-mono text-[13px]"
                  />
                  <p className="text-xs text-[var(--ink-muted)]">
                    Blocks private/internal IPs, loopback, metadata endpoints, embedded credentials, and non-HTTPS schemes.
                    {!gitAvailable && ' Serverless runtime uses HTTPS archive download for public github.com repos (no git binary required).'}
                  </p>
                </div>
              )}

              {mode !== 'web' && (
              <div className="grid gap-4 border-t border-[var(--border)] pt-5 sm:grid-cols-4">
                <label className="flex cursor-pointer items-start gap-2.5 text-[13px]">
                  <input
                    type="checkbox"
                    checked={checkVulns}
                    onChange={(e) => setCheckVulns(e.target.checked)}
                    className="mt-0.5 h-3.5 w-3.5 accent-[var(--ink)]"
                  />
                  <span>
                    <span className="font-medium">OSV + KEV/EPSS</span>
                    <span className="block text-[11px] text-[var(--ink-muted)]">
                      Third-party CVEs, active exploits &amp; EPSS.
                    </span>
                  </span>
                </label>

                <label className="flex cursor-pointer items-start gap-2.5 text-[13px]">
                  <input
                    type="checkbox"
                    checked={deepAi}
                    onChange={(e) => setDeepAi(e.target.checked)}
                    className="mt-0.5 h-3.5 w-3.5 accent-[var(--ink)]"
                  />
                  <span>
                    <span className="font-medium">Deep AI code audit</span>
                    <span className="block text-[11px] text-[var(--ink-muted)]">
                      {aiModelLabel ? `Line-level audit (${aiModelLabel})` : 'Needs local Ollama / LLM configured'}
                    </span>
                  </span>
                </label>

                <label className="flex cursor-pointer items-start gap-2.5 text-[13px]">
                  <input
                    type="checkbox"
                    checked={offline}
                    onChange={(e) => setOffline(e.target.checked)}
                    className="mt-0.5 h-3.5 w-3.5 accent-[var(--ink)]"
                  />
                  <span>
                    <span className="font-medium">Offline cache</span>
                    <span className="block text-[11px] text-[var(--ink-muted)]">
                      Disable outbound network calls.
                    </span>
                  </span>
                </label>

                <div className="space-y-1">
                  <label htmlFor="fail-on-select" className="block text-[11px] font-medium uppercase tracking-wider text-[var(--ink-muted)]">
                    Severity gate
                  </label>
                  <select
                    id="fail-on-select"
                    value={failOn}
                    onChange={(e) => setFailOn(e.target.value)}
                    className="input-field h-8 w-full rounded-[4px] px-2.5 text-xs"
                  >
                    <option value="">Report only</option>
                    <option value="critical">Fail on critical</option>
                    <option value="high">Fail on high</option>
                    <option value="medium">Fail on medium</option>
                    <option value="low">Fail on low</option>
                  </select>
                </div>
              </div>
              )}

              {checkVulns && offline && (
                <div
                  className="rounded-[4px] border px-3.5 py-2 text-xs"
                  style={{
                    borderColor: 'var(--warn-border)',
                    backgroundColor: 'var(--warn-soft)',
                    color: 'var(--warn)',
                  }}
                >
                  Both <strong>OSV check</strong> and <strong>Offline cache</strong> are enabled — outbound OSV.dev lookups are disabled, so uncached packages will report <code className="font-mono">not_checked</code>. Uncheck Offline cache for live advisories.
                </div>
              )}

              {error && (
                <div
                  role="alert"
                  className="flex flex-wrap items-center justify-between gap-2 rounded-[4px] border px-3.5 py-2.5 text-xs"
                  style={{
                    borderColor: 'var(--danger-border)',
                    backgroundColor: 'var(--danger-soft)',
                    color: 'var(--danger)',
                  }}
                >
                  <div className="flex items-start gap-2">
                    <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    <span>{error}</span>
                  </div>
                  {authError && (
                    <button
                      type="button"
                      onClick={openApiKeyModal}
                      className="btn-primary rounded-[4px] px-2.5 py-1 text-[11px] font-medium"
                    >
                      Enter API key
                    </button>
                  )}
                </div>
              )}

              <div className="flex items-center justify-between border-t border-[var(--border)] pt-4">
                <span className="font-mono text-[11px] text-[var(--ink-muted)]">
                  Temp dir deleted immediately after scan
                </span>
                <button
                  type="submit"
                  disabled={submitting}
                  className="btn-primary inline-flex h-9 items-center gap-2 rounded-[4px] px-5 text-[13px] font-medium disabled:cursor-not-allowed disabled:opacity-60"
                >
                  {submitting && <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />}
                  {submitting ? (mode === 'web' ? 'Auditing...' : 'Scanning...') : (mode === 'web' ? 'Run passive audit' : 'Run scan')}
                </button>
              </div>
            </div>
          </form>

          {webAudit && (
            <div className="space-y-4">
              <div className="panel rounded-[6px] p-4">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div>
                    <div className="font-mono font-medium text-[var(--ink)]">{webAudit.final_url}</div>
                    <div className="mt-0.5 font-mono text-[11px] text-[var(--ink-muted)]">
                      HTTP {webAudit.status_code} · {webAudit.checks_passed}/{webAudit.checks_total} header checks passed · {webAudit.findings.length} finding(s)
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => {
                        const blob = new Blob([JSON.stringify(webAudit, null, 2)], { type: 'application/json' });
                        const u = URL.createObjectURL(blob);
                        const a = document.createElement('a');
                        a.href = u;
                        a.download = 'sbomforge-web-audit.json';
                        document.body.appendChild(a);
                        a.click();
                        a.remove();
                        URL.revokeObjectURL(u);
                      }}
                      className="btn-secondary inline-flex h-7 items-center gap-1 rounded-[4px] px-2 font-mono text-[11px]"
                    >
                      <Download className="h-3 w-3" /> JSON
                    </button>
                    <button
                      type="button"
                      onClick={() => void downloadWebAuditHtml(webAudit.url, { useBrowser, aiTriage: webAiTriage })}
                      className="btn-secondary inline-flex h-7 items-center gap-1 rounded-[4px] px-2 font-mono text-[11px]"
                    >
                      <Download className="h-3 w-3" /> HTML
                    </button>
                    <span
                      className="tabular rounded-[3px] border px-2 py-0.5 font-mono text-[11px]"
                      style={
                        webAudit.findings.length === 0
                          ? { borderColor: 'var(--ok-border)', backgroundColor: 'var(--ok-soft)', color: 'var(--ok)' }
                          : { borderColor: 'var(--warn-border)', backgroundColor: 'var(--warn-soft)', color: 'var(--warn)' }
                      }
                    >
                      {webAudit.checks_passed}/{webAudit.checks_total} headers
                    </span>
                  </div>
                </div>
                {webAudit.browser_checked && (
                  <div className="mt-2 grid gap-2 border-t border-[var(--border)] pt-2 font-mono text-[11px] text-[var(--ink-secondary)] sm:grid-cols-4">
                    <div>engine: <span className="text-[var(--ink)]">{webAudit.browser_engine}</span></div>
                    <div>load: <span className="tabular text-[var(--ink)]">{webAudit.load_ms?.toFixed(0)} ms</span></div>
                    <div>3p origins: <span className="tabular text-[var(--ink)]">{webAudit.third_party_origins?.length || 0}</span></div>
                    <div className="truncate" title={webAudit.rendered_html_sha256 || ''}>
                      dom sha: <span className="text-[var(--ink)]">{webAudit.rendered_html_sha256?.slice(0, 12) || '—'}</span>
                    </div>
                  </div>
                )}
                {webAudit.browser_note && (
                  <p className="mt-2 border-t border-[var(--border)] pt-2 text-[11px] text-[var(--ink-muted)]">
                    {webAudit.browser_note}
                  </p>
                )}
              </div>

              {(webAudit.console_errors.length > 0 || (webAudit.page_errors?.length || 0) > 0 || webAudit.failed_requests.length > 0 || (webAudit.storage_keys_flagged?.length || 0) > 0) && (
                <div className="panel rounded-[6px] p-4 text-xs space-y-2">
                  <div className="font-mono text-[11px] uppercase tracking-wider text-[var(--ink-muted)]">DevTools runtime signals</div>
                  {(webAudit.page_errors || []).map((e, i) => (
                    <div key={`pe-${i}`} className="font-mono text-[11px]" style={{ color: 'var(--danger)' }}>[pageerror] {e}</div>
                  ))}
                  {webAudit.console_errors.map((e, i) => (
                    <div key={`ce-${i}`} className="font-mono text-[11px]" style={{ color: 'var(--warn)' }}>[console] {e}</div>
                  ))}
                  {webAudit.failed_requests.map((e, i) => (
                    <div key={`fr-${i}`} className="font-mono text-[11px] text-[var(--ink-secondary)]">[network] {e}</div>
                  ))}
                  {(webAudit.storage_keys_flagged || []).length > 0 && (
                    <div className="font-mono text-[11px] text-[var(--ink-muted)]">
                      [storage keys] {(webAudit.storage_keys_flagged || []).join(', ')}
                    </div>
                  )}
                </div>
              )}

              {webAudit.ai_triage && (
                <div className="panel rounded-[6px] p-4 text-xs space-y-1.5">
                  <div className="font-mono text-[11px] text-[var(--ink-muted)]">
                    AI triage: <strong className="text-[var(--ink)]">{webAudit.ai_triage.provider}</strong> / {webAudit.ai_triage.model}
                  </div>
                  <p className="text-[var(--ink)]">{webAudit.ai_triage.overview}</p>
                  {webAudit.ai_triage.note && (
                    <p className="text-[11px] text-[var(--ink-muted)]">{webAudit.ai_triage.note}</p>
                  )}
                </div>
              )}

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
                    {webAudit.headers.map((h) => (
                      <tr key={h.header}>
                        <td className="whitespace-nowrap px-4 py-2 font-mono text-[11px]">{h.header}</td>
                        <td className="px-3 py-2 font-mono text-[11px] uppercase" style={{ color: h.status === 'pass' ? 'var(--ok)' : h.status === 'warn' ? 'var(--warn)' : 'var(--danger)' }}>
                          {h.status}
                        </td>
                        <td className="px-3 py-2 text-[var(--ink-secondary)]">{h.detail}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {webAudit.findings.length > 0 && (
                <div className="panel overflow-hidden rounded-[6px]">
                  <ul className="divide-y divide-[var(--border)] text-xs">
                    {webAudit.findings.map((wf) => (
                      <li key={wf.id} className="space-y-1 px-4 py-3">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-[11px] font-medium uppercase" style={{ color: wf.severity === 'critical' || wf.severity === 'high' ? 'var(--danger)' : wf.severity === 'medium' ? 'var(--warn)' : 'var(--ink-muted)' }}>
                            [{wf.severity}]
                          </span>
                          <span className="font-medium text-[var(--ink)]">{wf.title}</span>
                          {wf.cwe && <span className="font-mono text-[10px] text-[var(--ink-muted)]">{wf.cwe}</span>}
                        </div>
                        <p className="text-[var(--ink-secondary)]">{wf.remediation}</p>
                        {wf.snippet && (
                          <code className="block truncate rounded bg-[var(--surface-subtle)] px-2 py-1 font-mono text-[10px] text-[var(--ink-muted)]">
                            {wf.snippet}
                          </code>
                        )}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}

          {events.length > 0 && (
            <div className="panel rounded-[6px] p-4" aria-live="polite">
              <div className="font-mono text-[11px] uppercase tracking-wider text-[var(--ink-muted)]">
                Scan log
              </div>
              <ol className="mt-2.5 space-y-1.5 font-mono text-xs">
                {events.map((ev, i) => (
                  <li key={`${ev.stage}-${i}`} className="flex items-center gap-2.5">
                    {ev.stage === 'failed' ? (
                      <AlertCircle className="h-3.5 w-3.5 shrink-0" style={{ color: 'var(--danger)' }} />
                    ) : (
                      <CheckCircle2 className="h-3.5 w-3.5 shrink-0" style={{ color: 'var(--ok)' }} />
                    )}
                    <span className="w-20 shrink-0 uppercase text-[10px] text-[var(--ink-muted)]">
                      {ev.stage}
                    </span>
                    <span className="text-[var(--ink-secondary)]">{ev.message}</span>
                  </li>
                ))}
              </ol>
            </div>
          )}
        </div>

        <aside className="space-y-4 lg:col-span-4">
          <div className="border-t border-[var(--ink)] pt-3">
            <h2 className="text-xs font-semibold uppercase tracking-wider">Isolation &amp; limits</h2>
            <dl className="mt-3 divide-y divide-[var(--border)] text-xs">
              {[
                ['Execution', 'Static parse only; no build scripts or project code run'],
                ['Archive guards', 'Zip-slip, symlink escape, and high-ratio zip bombs rejected'],
                ['SSRF protection', 'HTTPS only; private CIDRs, loopback, and metadata IPs blocked'],
                ['First-party privacy', 'sbomforge.yaml namespaces never leave the host'],
                ['Storage', serverless ? 'Ephemeral /tmp SQLite on serverless (reset on cold start)' : 'SQLite / PostgreSQL via SQLAlchemy'],
              ].map(([k, v]) => (
                <div key={k} className="grid grid-cols-12 gap-2 py-2.5">
                  <dt className="col-span-5 font-medium text-[var(--ink)]">{k}</dt>
                  <dd className="col-span-7 text-[var(--ink-muted)]">{v}</dd>
                </div>
              ))}
            </dl>
          </div>
          {serverless && (
            <div
              className="rounded-[4px] border px-3.5 py-2.5 text-xs leading-relaxed"
              style={{
                borderColor: 'var(--border-strong)',
                backgroundColor: 'var(--surface-subtle)',
                color: 'var(--ink-secondary)',
              }}
            >
              Serverless mode active: scans run synchronously within one request (4.5 MB limit). Use <code className="font-mono text-[11px]">docker compose up</code> or attach PostgreSQL for durable history and 50 MB uploads.
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}
