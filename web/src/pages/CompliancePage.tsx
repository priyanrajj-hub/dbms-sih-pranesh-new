import { useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { AlertTriangle, CheckCircle2, Loader2, XCircle } from 'lucide-react';
import {
  AUTH_CHANGE_EVENT,
  ApiError,
  ensureAuthRequired,
  getApiKey,
  getScan,
  listScans,
  type ScanResult,
  type ScanSummary,
} from '../api';
import { AuthPrompt } from '../components/AuthPrompt';

export function CompliancePage() {
  const [params, setParams] = useSearchParams();
  const selectedId = params.get('scan') || '';
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [scan, setScan] = useState<ScanResult | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [authState, setAuthState] = useState<'ok' | 'missing' | 'invalid'>('ok');
  const [authTick, setAuthTick] = useState(0);

  useEffect(() => {
    const onAuth = () => setAuthTick((n) => n + 1);
    window.addEventListener(AUTH_CHANGE_EVENT, onAuth);
    return () => window.removeEventListener(AUTH_CHANGE_EVENT, onAuth);
  }, []);

  useEffect(() => {
    let cancelled = false;
    setError(null);
    setLoading(true);
    ensureAuthRequired()
      .then(async (required) => {
        if (cancelled) return;
        if (required && !getApiKey()) {
          setScan(null);
          setAuthState('missing');
          return;
        }
        setAuthState('ok');
        const list = await listScans(50);
        if (cancelled) return;
        const done = list.filter((s) => s.status === 'completed');
        setScans(done);
        const targetId = selectedId || done[0]?.id || '';
        if (targetId) {
          const full = await getScan(targetId);
          if (!cancelled) setScan(full);
        } else {
          setScan(null);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          if (err instanceof ApiError && err.status === 401) {
            setAuthState('invalid');
          } else {
            setError(err instanceof Error ? err.message : 'Failed to load compliance report');
          }
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedId, authTick]);

  const passedCount = scan ? (scan.ntia?.elements || []).filter((e) => e.passed).length : 0;

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-end justify-between gap-3 border-b border-[var(--border)] pb-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Compliance</h1>
          <p className="mt-1 text-[13px] text-[var(--ink-secondary)]">
            Field-by-field NTIA minimum-elements audit, licence policy violations, and completeness gaps.
          </p>
        </div>
        {scan && (
          <select
            aria-label="Select scan for compliance view"
            value={selectedId || scan.id || ''}
            onChange={(e) => setParams({ scan: e.target.value })}
            className="input-field h-8 rounded-[4px] px-2.5 text-xs"
          >
            {scans.map((s) => (
              <option key={s.id} value={s.id}>{s.root_name} ({s.id.slice(0, 8)})</option>
            ))}
          </select>
        )}
      </div>

      {loading ? (
        <div className="flex items-center gap-2 py-12 font-mono text-xs text-[var(--ink-muted)]">
          <Loader2 className="h-4 w-4 animate-spin" /> Loading compliance audit...
        </div>
      ) : authState !== 'ok' ? (
        <AuthPrompt invalid={authState === 'invalid'} context="compliance reports" />
      ) : error ? (
        <div
          role="alert"
          className="rounded-[6px] border p-4 text-xs"
          style={{
            borderColor: 'var(--danger-border)',
            backgroundColor: 'var(--danger-soft)',
            color: 'var(--danger)',
          }}
        >
          {error}
        </div>
      ) : !scan ? (
        <div className="panel rounded-[6px] border-dashed px-6 py-12 text-center">
          <p className="text-sm font-medium">No completed scan available for compliance review.</p>
          <Link to="/scan" className="btn-primary mt-4 inline-flex h-8 items-center rounded-[4px] px-3.5 text-xs font-medium">
            Scan a project
          </Link>
        </div>
      ) : (
        <>

      <section className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-[15px] font-semibold tracking-tight">NTIA 7 minimum elements</h2>
          <span
            className="tabular inline-flex items-center rounded-[3px] border px-2 py-0.5 font-mono text-[11px]"
            style={
              scan.ntia?.passed
                ? { borderColor: 'var(--ok-border)', backgroundColor: 'var(--ok-soft)', color: 'var(--ok)' }
                : { borderColor: 'var(--warn-border)', backgroundColor: 'var(--warn-soft)', color: 'var(--warn)' }
            }
          >
            {passedCount} / {scan.ntia?.elements.length || 7} passed{scan.ntia?.passed ? '' : ' · unknowns left unasserted'}
          </span>
        </div>

        <div className="panel overflow-hidden rounded-[6px]">
          <ul className="divide-y divide-[var(--border)]">
            {(scan.ntia?.elements || []).map((el) => (
              <li key={el.element} className="grid gap-3 px-4 py-3.5 sm:grid-cols-12 sm:items-center">
                <div className="flex items-center gap-2 sm:col-span-4">
                  {el.passed ? (
                    <CheckCircle2 className="h-4 w-4 shrink-0" style={{ color: 'var(--ok)' }} />
                  ) : (
                    <XCircle className="h-4 w-4 shrink-0" style={{ color: 'var(--danger)' }} />
                  )}
                  <span className="text-[13px] font-medium">{el.element}</span>
                </div>
                <div className="space-y-1 sm:col-span-6">
                  <div className="text-xs text-[var(--ink-secondary)]">{el.detail}</div>
                  {el.missing_examples.length > 0 && (
                    <div className="font-mono text-[11px] text-[var(--ink-muted)]">
                      missing: {el.missing_examples.join(', ')}
                    </div>
                  )}
                </div>
                <div className="flex items-center gap-3 sm:col-span-2 sm:justify-end">
                  <div className="h-1 w-20 overflow-hidden bg-[var(--surface-subtle)] sm:w-16">
                    <div
                      className="h-full"
                      style={{
                        width: `${Math.min(100, Math.max(0, el.coverage_pct))}%`,
                        backgroundColor: el.passed ? 'var(--ok)' : 'var(--warn)',
                      }}
                    />
                  </div>
                  <span className="tabular w-12 text-right font-mono text-xs font-medium">
                    {el.coverage_pct.toFixed(1)}%
                  </span>
                </div>
              </li>
            ))}
          </ul>
        </div>
      </section>

      <div className="grid gap-6 lg:grid-cols-2">
        <section className="space-y-3">
          <h2 className="text-[15px] font-semibold tracking-tight">Licence policy issues</h2>
          <div className="panel rounded-[6px] p-4">
            {scan.policy.license_violations.length === 0 ? (
              <p className="font-mono text-xs" style={{ color: 'var(--ok)' }}>No licence policy violations recorded.</p>
            ) : (
              <ul className="divide-y divide-[var(--border)] text-xs">
                {scan.policy.license_violations.map((v, i) => (
                  <li key={i} className="py-2.5 first:pt-0 last:pb-0">
                    <div className="font-mono font-medium">{v.component_name}@{v.component_version || '?'}</div>
                    <div className="mt-0.5" style={{ color: 'var(--danger)' }}>{v.detail}</div>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </section>

        <section className="space-y-3">
          <h2 className="text-[15px] font-semibold tracking-tight">Completeness gaps</h2>
          <div className="panel rounded-[6px] p-4">
            {scan.metadata.completeness_issues.length === 0 ? (
              <p className="font-mono text-xs" style={{ color: 'var(--ok)' }}>Zero completeness warnings — lockfiles covered declared ecosystems.</p>
            ) : (
              <ul className="divide-y divide-[var(--border)] text-xs">
                {scan.metadata.completeness_issues.map((issue, i) => (
                  <li key={i} className="flex items-start gap-2.5 py-2.5 first:pt-0 last:pb-0">
                    <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" style={{ color: 'var(--warn)' }} />
                    <div>
                      <div className="font-mono font-medium">{issue.file} ({issue.ecosystem})</div>
                      <div className="mt-0.5 text-[var(--ink-secondary)]">{issue.reason}</div>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </section>
      </div>
        </>
      )}
    </div>
  );
}
