import { useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { AlertTriangle, CheckCircle2, Loader2, XCircle } from 'lucide-react';
import { ApiError, getScan, listScans, type ScanResult, type ScanSummary } from '../api';

export function CompliancePage() {
  const [params, setParams] = useSearchParams();
  const selectedId = params.get('scan') || '';
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [scan, setScan] = useState<ScanResult | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    listScans(50)
      .then(async (list) => {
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
            setError('Unauthorized (401). Set SBOMFORGE_API_KEY via "API Key" in the top bar.');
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
  }, [selectedId]);

  if (loading) {
    return (
      <div className="flex items-center gap-2 py-16 text-sm text-slate-500">
        <Loader2 className="h-4 w-4 animate-spin" /> Loading compliance audit...
      </div>
    );
  }

  if (error) {
    return (
      <div role="alert" className="rounded-xl border border-rose-300 bg-rose-50 p-5 text-sm text-rose-800 dark:border-rose-900 dark:bg-rose-950/40 dark:text-rose-200">
        {error}
      </div>
    );
  }

  if (!scan) {
    return (
      <div className="rounded-xl border border-dashed border-slate-300 bg-white p-10 text-center dark:border-slate-700 dark:bg-slate-900">
        <p className="text-sm font-medium">No completed scan available for compliance review.</p>
        <Link to="/scan" className="mt-4 inline-block rounded-lg bg-sky-600 px-4 py-2 text-xs font-semibold text-white">Scan a project</Link>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Compliance &amp; NTIA Minimum Elements</h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Field-by-field NTIA element audit, licence policy violations, and scan completeness gaps.
          </p>
        </div>
        <select
          aria-label="Select scan for compliance view"
          value={selectedId || scan.id || ''}
          onChange={(e) => setParams({ scan: e.target.value })}
          className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs dark:border-slate-700 dark:bg-slate-900"
        >
          {scans.map((s) => (
            <option key={s.id} value={s.id}>{s.root_name} ({s.id.slice(0, 8)})</option>
          ))}
        </select>
      </div>

      <section className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex items-center justify-between">
          <h2 className="text-lg font-semibold">NTIA 7 Minimum Elements</h2>
          <span
            className={`rounded-full px-3 py-1 text-xs font-semibold ${
              scan.ntia?.passed
                ? 'bg-emerald-100 text-emerald-800 dark:bg-emerald-950/70 dark:text-emerald-300'
                : 'bg-amber-100 text-amber-800 dark:bg-amber-950/70 dark:text-amber-300'
            }`}
          >
            {scan.ntia?.passed ? 'ALL 7 PASSED' : 'GAPS PRESENT (NO FAKE VALUES)'}
          </span>
        </div>
        <div className="mt-4 space-y-3">
          {(scan.ntia?.elements || []).map((el) => (
            <div key={el.element} className="rounded-lg border border-slate-200 p-4 dark:border-slate-800">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-sm font-semibold">
                  {el.passed ? (
                    <CheckCircle2 className="h-4 w-4 text-emerald-600" />
                  ) : (
                    <XCircle className="h-4 w-4 text-rose-600" />
                  )}
                  {el.element}
                </div>
                <span className="font-mono text-xs font-semibold">{el.coverage_pct.toFixed(1)}%</span>
              </div>
              <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                <div
                  className={`h-full ${el.passed ? 'bg-emerald-500' : 'bg-amber-500'}`}
                  style={{ width: `${Math.min(100, Math.max(0, el.coverage_pct))}%` }}
                />
              </div>
              <p className="mt-2 text-xs text-slate-600 dark:text-slate-400">{el.detail}</p>
              {el.missing_examples.length > 0 && (
                <p className="mt-1 font-mono text-[11px] text-slate-500">
                  Missing examples: {el.missing_examples.join(', ')}
                </p>
              )}
            </div>
          ))}
        </div>
      </section>

      <div className="grid gap-6 lg:grid-cols-2">
        <section className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
          <h2 className="text-lg font-semibold">Licence Policy Issues</h2>
          {scan.policy.license_violations.length === 0 ? (
            <p className="mt-3 text-xs text-emerald-700 dark:text-emerald-400">No licence policy violations recorded for this scan.</p>
          ) : (
            <ul className="mt-3 space-y-2 text-xs">
              {scan.policy.license_violations.map((v, i) => (
                <li key={i} className="rounded-lg border border-rose-200 bg-rose-50 p-3 dark:border-rose-900 dark:bg-rose-950/40">
                  <div className="font-mono font-semibold">{v.component_name}@{v.component_version || '?'}</div>
                  <div className="mt-0.5 text-rose-800 dark:text-rose-200">{v.detail}</div>
                </li>
              ))}
            </ul>
          )}
        </section>

        <section className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
          <h2 className="text-lg font-semibold">Completeness Gaps</h2>
          {scan.metadata.completeness_issues.length === 0 ? (
            <p className="mt-3 text-xs text-emerald-700 dark:text-emerald-400">Zero completeness warnings — lockfiles covered declared ecosystems.</p>
          ) : (
            <ul className="mt-3 space-y-2 text-xs">
              {scan.metadata.completeness_issues.map((issue, i) => (
                <li key={i} className="flex items-start gap-2 rounded-lg border border-amber-200 bg-amber-50 p-3 dark:border-amber-900 dark:bg-amber-950/40">
                  <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-600" />
                  <div>
                    <div className="font-mono font-semibold">{issue.file} ({issue.ecosystem})</div>
                    <div className="mt-0.5 text-slate-700 dark:text-slate-300">{issue.reason}</div>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </div>
  );
}
