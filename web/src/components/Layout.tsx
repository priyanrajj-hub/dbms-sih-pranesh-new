import { useEffect, useState, type ReactNode } from 'react';
import { Link, NavLink } from 'react-router-dom';
import { KeyRound, Moon, Sun, X } from 'lucide-react';
import { fetchHealth, getApiKey, OPEN_KEY_MODAL_EVENT, setApiKey, type HealthResponse } from '../api';

interface LayoutProps {
  children: ReactNode;
}

function BrandMark() {
  return (
    <svg width="18" height="18" viewBox="0 0 18 18" fill="none" aria-hidden="true" className="shrink-0">
      <rect x="1.5" y="1.5" width="6" height="6" rx="1" stroke="currentColor" strokeWidth="1.5" />
      <rect x="10.5" y="1.5" width="6" height="6" rx="1" stroke="currentColor" strokeWidth="1.5" />
      <rect x="1.5" y="10.5" width="6" height="6" rx="1" stroke="currentColor" strokeWidth="1.5" />
      <rect x="10.5" y="10.5" width="6" height="6" rx="1" fill="currentColor" />
      <path d="M7.5 4.5H10.5M4.5 7.5V10.5M13.5 7.5V10.5M7.5 13.5H10.5" stroke="currentColor" strokeWidth="1.5" />
    </svg>
  );
}

const NAV_ITEMS = [
  { to: '/', label: 'Overview', end: true },
  { to: '/scan', label: 'New Scan', end: false },
  { to: '/review', label: 'Full Review', end: false },
  { to: '/history', label: 'History', end: false },
  { to: '/compliance', label: 'Compliance', end: false },
  { to: '/ai', label: 'AI Hub', end: false },
  { to: '/docs', label: 'Docs', end: false },
];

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
    const onOpen = () => {
      setKeyInput(getApiKey());
      setKeyOpen(true);
    };
    window.addEventListener(OPEN_KEY_MODAL_EVENT, onOpen);
    return () => window.removeEventListener(OPEN_KEY_MODAL_EVENT, onOpen);
  }, []);

  useEffect(() => {
    if (!keyOpen) return;
    const onKey = (ev: KeyboardEvent) => {
      if (ev.key === 'Escape') setKeyOpen(false);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [keyOpen]);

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
    `relative flex h-12 items-center px-2.5 text-[13px] font-medium transition-colors whitespace-nowrap ${
      isActive
        ? 'text-[var(--ink)] after:absolute after:bottom-0 after:left-2.5 after:right-2.5 after:h-[2px] after:bg-[var(--ink)]'
        : 'text-[var(--ink-muted)] hover:text-[var(--ink)]'
    }`;

  return (
    <div className="flex min-h-screen flex-col bg-[var(--bg)] text-[var(--ink)]">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-50 focus:rounded-[4px] focus:px-3 focus:py-2 focus:text-xs focus:font-medium btn-primary"
      >
        Skip to content
      </a>

      <header className="sticky top-0 z-30 border-b border-[var(--border)] bg-[var(--surface)]">
        <div className="mx-auto flex h-12 max-w-[1360px] items-center justify-between gap-4 px-4 sm:px-6">
          <div className="flex min-w-0 items-center gap-5">
            <Link to="/" className="flex items-center gap-2 text-[var(--ink)] shrink-0">
              <BrandMark />
              <span className="text-[14px] font-semibold tracking-tight">SBOMForge</span>
              <span className="hidden font-mono text-[10px] text-[var(--ink-muted)] sm:inline">
                0.1.0
              </span>
            </Link>

            <nav aria-label="Primary navigation" className="hidden items-center gap-1 md:flex">
              {NAV_ITEMS.map((item) => (
                <NavLink key={item.to} to={item.to} end={item.end} className={navClass}>
                  {item.label}
                </NavLink>
              ))}
            </nav>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <span
              className="hidden items-center gap-1.5 pr-2 font-mono text-[11px] text-[var(--ink-muted)] sm:inline-flex"
              title={
                health
                  ? `API v${health.version} · db: ${health.database_dialect || 'unknown'} ${health.database}${health.database_latency_ms != null ? ` (${health.database_latency_ms} ms)` : ''}`
                  : 'API unreachable'
              }
            >
              <span
                className="h-1.5 w-1.5 rounded-full"
                style={{
                  backgroundColor: health
                    ? 'var(--ok)'
                    : healthErr
                      ? 'var(--danger)'
                      : 'var(--ink-muted)',
                }}
              />
              {health ? `api ${health.version}` : healthErr ? 'api offline' : 'checking'}
            </span>

            {health?.auth_required !== false && (
              <button
                type="button"
                onClick={() => setKeyOpen(true)}
                className="btn-secondary inline-flex h-7 items-center gap-1.5 rounded-[4px] px-2.5 text-[12px] font-medium"
                aria-label={hasKey ? 'API key configured — edit key' : 'Configure API key'}
              >
                <KeyRound className="h-3.5 w-3.5" aria-hidden="true" style={{ color: hasKey ? 'var(--ok)' : 'var(--warn)' }} />
                <span className="hidden sm:inline">{hasKey ? 'Key set' : 'API key'}</span>
              </button>
            )}

            <button
              type="button"
              onClick={() => setDark((d) => !d)}
              className="btn-secondary inline-flex h-7 w-7 items-center justify-center rounded-[4px]"
              aria-label={dark ? 'Switch to light mode' : 'Switch to dark mode'}
            >
              {dark ? <Sun className="h-3.5 w-3.5" aria-hidden="true" /> : <Moon className="h-3.5 w-3.5" aria-hidden="true" />}
            </button>
          </div>
        </div>

        <div className="relative border-t border-[var(--border)] md:hidden">
          <nav
            aria-label="Mobile navigation"
            className="flex items-center gap-1 overflow-x-auto px-3 pr-8"
          >
            {NAV_ITEMS.map((item) => (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.end}
                className={({ isActive }) =>
                  `relative flex h-10 shrink-0 items-center px-2.5 text-[12px] font-medium ${
                    isActive
                      ? 'text-[var(--ink)] after:absolute after:bottom-0 after:left-2.5 after:right-2.5 after:h-[2px] after:bg-[var(--ink)]'
                      : 'text-[var(--ink-muted)]'
                  }`
                }
              >
                {item.label}
              </NavLink>
            ))}
          </nav>
          <div
            aria-hidden="true"
            className="pointer-events-none absolute inset-y-0 right-0 w-8 bg-gradient-to-l from-[var(--surface)] to-transparent"
          />
        </div>
      </header>

      <main id="main-content" className="mx-auto w-full max-w-[1360px] flex-1 px-4 py-8 sm:px-6">
        {children}
      </main>

      <footer className="border-t border-[var(--border)]">
        <div className="mx-auto flex max-w-[1360px] flex-wrap items-center justify-between gap-2 px-4 py-4 font-mono text-[11px] text-[var(--ink-muted)] sm:px-6">
          <span>SBOMForge · SIH1449</span>
          <span>CycloneDX 1.7 / 1.6 · SPDX 2.3 · OSV.dev (third-party PURLs only)</span>
        </div>
      </footer>

      {keyOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="apikey-title"
          onClick={(e) => {
            if (e.target === e.currentTarget) setKeyOpen(false);
          }}
        >
          <div className="panel w-full max-w-md rounded-[6px] p-5 shadow-lg">
            <div className="flex items-center justify-between">
              <h2 id="apikey-title" className="text-sm font-semibold">API authentication</h2>
              <button
                type="button"
                onClick={() => setKeyOpen(false)}
                className="rounded-[4px] p-1 text-[var(--ink-muted)] hover:bg-[var(--surface-subtle)] hover:text-[var(--ink)]"
                aria-label="Close modal"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <p className="mt-2 text-xs leading-relaxed text-[var(--ink-secondary)]">
              Kept in <code className="rounded bg-[var(--surface-subtle)] px-1 py-0.5 text-[11px]">sessionStorage</code> for this tab only and sent via{' '}
              <code className="rounded bg-[var(--surface-subtle)] px-1 py-0.5 text-[11px]">X-API-Key</code>. Must match{' '}
              <code className="rounded bg-[var(--surface-subtle)] px-1 py-0.5 text-[11px]">SBOMFORGE_API_KEY</code> on the server.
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
              <label htmlFor="api-key-input" className="block text-[11px] font-medium uppercase tracking-wider text-[var(--ink-muted)]">
                X-API-Key
              </label>
              <input
                id="api-key-input"
                type="password"
                value={keyInput}
                onChange={(e) => setKeyInput(e.target.value)}
                placeholder="SBOMFORGE_API_KEY"
                className="input-field w-full rounded-[4px] px-3 py-2 font-mono text-xs"
                autoFocus
              />
              <div className="flex items-center justify-between pt-1">
                <button
                  type="button"
                  onClick={() => {
                    setKeyInput('');
                    setApiKey('');
                    setHasKey(false);
                    setKeyOpen(false);
                  }}
                  className="text-xs text-[var(--ink-muted)] hover:text-[var(--danger)]"
                >
                  Clear key
                </button>
                <div className="flex gap-2">
                  <button
                    type="button"
                    onClick={() => setKeyOpen(false)}
                    className="btn-secondary rounded-[4px] px-3 py-1.5 text-xs font-medium"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="btn-primary rounded-[4px] px-3 py-1.5 text-xs font-medium"
                  >
                    Save
                  </button>
                </div>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
