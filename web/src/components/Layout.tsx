import { useEffect, useState, type ReactNode } from 'react';
import { Link, NavLink } from 'react-router-dom';
import { KeyRound, Moon, Shield, Sun, X } from 'lucide-react';
import { fetchHealth, getApiKey, setApiKey, type HealthResponse } from '../api';

interface LayoutProps {
  children: ReactNode;
}

export function Layout({ children }: LayoutProps) {
  const [dark, setDark] = useState<boolean>(() => {
    const saved = localStorage.getItem('sbomforge_theme');
    if (saved) return saved === 'dark';
    return window.matchMedia('(prefers-color-scheme: dark)').matches;
  });
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthErr, setHealthErr] = useState(false);
  const [keyOpen, setKeyOpen] = useState(false);
  const [keyInput, setKeyInput] = useState(() => getApiKey());
  const [hasKey, setHasKey] = useState(() => Boolean(getApiKey()));

  useEffect(() => {
    document.documentElement.classList.toggle('dark', dark);
    localStorage.setItem('sbomforge_theme', dark ? 'dark' : 'light');
  }, [dark]);

  useEffect(() => {
    let cancelled = false;
    fetchHealth()
      .then((h) => {
        if (!cancelled) {
          setHealth(h);
          setHealthErr(false);
        }
      })
      .catch(() => {
        if (!cancelled) setHealthErr(true);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const navClass = ({ isActive }: { isActive: boolean }) =>
    `rounded-md px-3 py-1.5 text-sm font-medium transition-colors ${
      isActive
        ? 'bg-sky-600 text-white'
        : 'text-slate-600 hover:bg-slate-200/70 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-white'
    }`;

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-50 focus:rounded focus:bg-sky-600 focus:px-3 focus:py-2 focus:text-sm focus:text-white"
      >
        Skip to content
      </a>

      <header className="sticky top-0 z-30 border-b border-slate-200 bg-white/95 backdrop-blur dark:border-slate-800 dark:bg-slate-950/95">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6">
          <Link to="/" className="flex items-center gap-2 font-semibold tracking-tight text-slate-900 dark:text-white">
            <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-sky-600 text-white">
              <Shield className="h-4 w-4" aria-hidden="true" />
            </span>
            <span className="text-base">SBOMForge</span>
            <span className="hidden rounded border border-slate-300 px-1.5 py-0.5 font-mono text-[10px] font-medium text-slate-600 sm:inline dark:border-slate-700 dark:text-slate-400">
              SIH1449
            </span>
          </Link>

          <nav aria-label="Primary navigation" className="flex flex-wrap items-center gap-1">
            <NavLink to="/" end className={navClass}>Overview</NavLink>
            <NavLink to="/scan" className={navClass}>New Scan</NavLink>
            <NavLink to="/history" className={navClass}>History &amp; Diff</NavLink>
            <NavLink to="/compliance" className={navClass}>Compliance</NavLink>
            <NavLink to="/docs" className={navClass}>Docs</NavLink>
          </nav>

          <div className="flex items-center gap-2">
            <span
              className={`hidden items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs md:inline-flex ${
                health
                  ? 'border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300'
                  : healthErr
                  ? 'border-rose-300 bg-rose-50 text-rose-800 dark:border-rose-800 dark:bg-rose-950/60 dark:text-rose-300'
                  : 'border-slate-300 bg-slate-100 text-slate-600 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-400'
              }`}
              title={health ? `API v${health.version} (${health.database})` : 'API unreachable'}
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  health ? 'bg-emerald-500' : healthErr ? 'bg-rose-500' : 'bg-slate-400'
                }`}
              />
              {health ? `API v${health.version}` : healthErr ? 'API Offline' : 'Connecting...'}
            </span>

            <button
              type="button"
              onClick={() => setKeyOpen(true)}
              className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs font-medium transition-colors ${
                hasKey
                  ? 'border-emerald-300 text-emerald-700 hover:bg-emerald-50 dark:border-emerald-800 dark:text-emerald-300 dark:hover:bg-emerald-950/50'
                  : 'border-amber-300 text-amber-800 hover:bg-amber-50 dark:border-amber-700 dark:text-amber-300 dark:hover:bg-amber-950/50'
              }`}
              aria-label={hasKey ? 'API key configured — edit key' : 'Configure API key'}
            >
              <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
              <span className="hidden sm:inline">{hasKey ? 'Key Set' : 'API Key'}</span>
            </button>

            <button
              type="button"
              onClick={() => setDark((d) => !d)}
              className="inline-flex h-8 w-8 items-center justify-center rounded-md border border-slate-300 text-slate-600 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
              aria-label={dark ? 'Switch to light mode' : 'Switch to dark mode'}
            >
              {dark ? <Sun className="h-4 w-4" aria-hidden="true" /> : <Moon className="h-4 w-4" aria-hidden="true" />}
            </button>
          </div>
        </div>
      </header>

      <main id="main-content" className="mx-auto max-w-7xl px-4 py-8 sm:px-6">
        {children}
      </main>

      <footer className="mt-12 border-t border-slate-200 py-6 text-center text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
        SBOMForge — Custom &amp; polyglot SBOM generator. CycloneDX 1.7/1.6 · SPDX 2.3 · OSV.dev (third-party only) · Zero mock data.
      </footer>

      {keyOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="apikey-title"
        >
          <div className="w-full max-w-md rounded-xl border border-slate-200 bg-white p-6 shadow-xl dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-center justify-between">
              <h2 id="apikey-title" className="text-base font-semibold">API Authentication Key</h2>
              <button
                type="button"
                onClick={() => setKeyOpen(false)}
                className="rounded p-1 hover:bg-slate-100 dark:hover:bg-slate-800"
                aria-label="Close modal"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <p className="mt-2 text-xs text-slate-600 dark:text-slate-400">
              Stored in <code className="rounded bg-slate-100 px-1 dark:bg-slate-800">sessionStorage</code> for this browser tab only and sent as <code className="rounded bg-slate-100 px-1 dark:bg-slate-800">X-API-Key</code>. Matches <code className="rounded bg-slate-100 px-1 dark:bg-slate-800">SBOMFORGE_API_KEY</code> on the server.
            </p>
            <form
              className="mt-4 space-y-3"
              onSubmit={(e) => {
                e.preventDefault();
                setApiKey(keyInput);
                setHasKey(Boolean(keyInput.trim()));
                setKeyOpen(false);
              }}
            >
              <label htmlFor="api-key-input" className="block text-xs font-medium">
                X-API-Key
              </label>
              <input
                id="api-key-input"
                type="password"
                value={keyInput}
                onChange={(e) => setKeyInput(e.target.value)}
                placeholder="Paste server SBOMFORGE_API_KEY"
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-slate-950"
                autoFocus
              />
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => {
                    setKeyInput('');
                    setApiKey('');
                    setHasKey(false);
                    setKeyOpen(false);
                  }}
                  className="rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
                >
                  Clear
                </button>
                <button
                  type="submit"
                  className="rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-sky-700"
                >
                  Save Key
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
