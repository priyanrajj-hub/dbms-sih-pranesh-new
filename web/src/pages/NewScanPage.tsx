import { useEffect, useRef, useState, type DragEvent, type FormEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import { AlertCircle, CheckCircle2, FileArchive, GitBranch, Loader2, Upload } from 'lucide-react';
import { AUTH_CHANGE_EVENT, ApiError, fetchHealth, openApiKeyModal, streamScanEvents, submitScan } from '../api';

interface StageEvent {
  stage: string;
  message: string;
}

export function NewScanPage() {
  const navigate = useNavigate();
  const [mode, setMode] = useState<'zip' | 'git'>('zip');
  const [file, setFile] = useState<File | null>(null);
  const [gitUrl, setGitUrl] = useState('');
  const [checkVulns, setCheckVulns] = useState(false);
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

              <div className="grid gap-4 border-t border-[var(--border)] pt-5 sm:grid-cols-3">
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
                  {submitting ? 'Scanning...' : 'Run scan'}
                </button>
              </div>
            </div>
          </form>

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
