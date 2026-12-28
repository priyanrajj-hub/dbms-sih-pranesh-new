import { useEffect, useRef, useState, type DragEvent, type FormEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import { AlertCircle, CheckCircle2, FileArchive, GitBranch, Info, Loader2, Upload } from 'lucide-react';
import { ApiError, fetchHealth, streamScanEvents, submitScan } from '../api';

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
  const [events, setEvents] = useState<StageEvent[]>([]);
  const [serverless, setServerless] = useState(false);
  const [gitAvailable, setGitAvailable] = useState(true);
  const abortRef = useRef<AbortController | null>(null);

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
          { stage: 'scanning', message: 'Parsing manifests, AST imports, vendored files, and optional OSV lookup...' },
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
        setError('Unauthorized (401). Click "API Key" in the top bar and enter SBOMFORGE_API_KEY.');
      } else if (err instanceof Error && err.name !== 'AbortError') {
        setError(err.message);
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">New Scan</h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Upload a repository archive or point to a public HTTPS git URL. Scans run in an isolated temporary directory removed immediately afterwards and never execute uploaded code.
        </p>
      </div>

      <form
        onSubmit={handleSubmit}
        className="space-y-6 rounded-xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-800 dark:bg-slate-900"
      >
        <div role="tablist" aria-label="Scan source" className="grid grid-cols-2 gap-2 rounded-lg bg-slate-100 p-1 dark:bg-slate-950">
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'zip'}
            onClick={() => setMode('zip')}
            className={`inline-flex items-center justify-center gap-2 rounded-md px-3 py-2 text-sm font-medium transition ${
              mode === 'zip'
                ? 'bg-white text-slate-900 shadow-sm dark:bg-slate-800 dark:text-white'
                : 'text-slate-600 dark:text-slate-400'
            }`}
          >
            <FileArchive className="h-4 w-4" aria-hidden="true" />
            ZIP Archive
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'git'}
            onClick={() => setMode('git')}
            className={`inline-flex items-center justify-center gap-2 rounded-md px-3 py-2 text-sm font-medium transition ${
              mode === 'git'
                ? 'bg-white text-slate-900 shadow-sm dark:bg-slate-800 dark:text-white'
                : 'text-slate-600 dark:text-slate-400'
            }`}
          >
            <GitBranch className="h-4 w-4" aria-hidden="true" />
            Public Git URL
          </button>
        </div>

        {mode === 'zip' ? (
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={handleDrop}
            className={`flex flex-col items-center justify-center rounded-xl border-2 border-dashed px-6 py-10 text-center transition ${
              dragging
                ? 'border-sky-500 bg-sky-50 dark:bg-sky-950/30'
                : 'border-slate-300 bg-slate-50 dark:border-slate-700 dark:bg-slate-950'
            }`}
          >
            <Upload className="h-8 w-8 text-slate-400" aria-hidden="true" />
            <p className="mt-3 text-sm font-medium">
              {file ? file.name : 'Drag & drop your project .zip here'}
            </p>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              {file
                ? `${(file.size / 1024).toFixed(1)} KB selected — zip-slip, symlinks & zip bombs are blocked server-side.`
                : serverless
                  ? 'Max 4.5 MB payload on serverless hosting (50 MB on Docker Compose).'
                  : 'Max 50 MB compressed / 200 MB uncompressed.'}
            </p>
            <label className="mt-4 cursor-pointer rounded-lg border border-slate-300 bg-white px-4 py-1.5 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:hover:bg-slate-800">
              Choose file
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
            <label htmlFor="git-url-input" className="block text-sm font-medium">
              Repository HTTPS URL
            </label>
            <input
              id="git-url-input"
              type="url"
              value={gitUrl}
              onChange={(e) => setGitUrl(e.target.value)}
              placeholder="https://github.com/org/repo.git"
              className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-slate-950"
            />
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Private IPs, loopback, metadata endpoints, embedded credentials, and non-HTTPS schemes are rejected.
              {!gitAvailable && ' Note: git binary is unavailable in this serverless runtime — use ZIP Archive upload here, or run Docker Compose for git URL cloning.'}
            </p>
          </div>
        )}

        {serverless && (
          <div className="flex items-start gap-2 rounded-lg border border-sky-200 bg-sky-50 px-4 py-2.5 text-xs text-sky-900 dark:border-sky-900 dark:bg-sky-950/40 dark:text-sky-200">
            <Info className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
            <span>
              Running on serverless hosting: scans execute synchronously inside one invocation and SQLite history in <code>/tmp</code> may reset on cold starts. Connect PostgreSQL via <code>SBOMFORGE_DATABASE_URL</code> or run <code>docker compose up</code> for durable storage and 50 MB uploads.
            </span>
          </div>
        )}

        <div className="grid gap-4 border-t border-slate-200 pt-5 sm:grid-cols-3 dark:border-slate-800">
          <label className="flex items-start gap-2.5 text-sm">
            <input
              type="checkbox"
              checked={checkVulns}
              onChange={(e) => setCheckVulns(e.target.checked)}
              className="mt-0.5 h-4 w-4 rounded border-slate-300 text-sky-600"
            />
            <span>
              <span className="font-medium">OSV Vulnerability Scan</span>
              <span className="block text-xs text-slate-500 dark:text-slate-400">
                Third-party PURLs only. First-party excluded.
              </span>
            </span>
          </label>

          <label className="flex items-start gap-2.5 text-sm">
            <input
              type="checkbox"
              checked={offline}
              onChange={(e) => setOffline(e.target.checked)}
              className="mt-0.5 h-4 w-4 rounded border-slate-300 text-sky-600"
            />
            <span>
              <span className="font-medium">Offline Cache Only</span>
              <span className="block text-xs text-slate-500 dark:text-slate-400">
                No outbound network requests.
              </span>
            </span>
          </label>

          <div className="space-y-1">
            <label htmlFor="fail-on-select" className="block text-sm font-medium">
              Severity Gate
            </label>
            <select
              id="fail-on-select"
              value={failOn}
              onChange={(e) => setFailOn(e.target.value)}
              className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm dark:border-slate-700 dark:bg-slate-950"
            >
              <option value="">None (report only)</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>
        </div>

        {error && (
          <div role="alert" className="flex items-start gap-2 rounded-lg border border-rose-300 bg-rose-50 px-4 py-3 text-sm text-rose-800 dark:border-rose-900 dark:bg-rose-950/40 dark:text-rose-200">
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
            <span>{error}</span>
          </div>
        )}

        <button
          type="submit"
          disabled={submitting}
          className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-sky-600 px-5 py-2.5 text-sm font-semibold text-white transition hover:bg-sky-700 disabled:cursor-not-allowed disabled:opacity-60"
        >
          {submitting ? (
            <>
              <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
              Scanning...
            </>
          ) : (
            'Start Scan'
          )}
        </button>
      </form>

      {events.length > 0 && (
        <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900" aria-live="polite">
          <h2 className="text-sm font-semibold">Live Scan Progress</h2>
          <ol className="mt-3 space-y-2 text-xs">
            {events.map((ev, i) => (
              <li key={`${ev.stage}-${i}`} className="flex items-center gap-2.5">
                {ev.stage === 'failed' ? (
                  <AlertCircle className="h-4 w-4 text-rose-500" />
                ) : (
                  <CheckCircle2 className="h-4 w-4 text-emerald-500" />
                )}
                <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono uppercase text-[10px] dark:bg-slate-800">
                  {ev.stage}
                </span>
                <span className="text-slate-700 dark:text-slate-300">{ev.message}</span>
              </li>
            ))}
          </ol>
        </div>
      )}
    </div>
  );
}
