import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowLeftRight, Database, Loader2, Plus, Trash2 } from 'lucide-react';
import {
  AUTH_CHANGE_EVENT,
  ApiError,
  clearOsvCache,
  deleteScan,
  diffSbomFiles,
  diffScansById,
  ensureAuthRequired,
  fetchDbStats,
  getApiKey,
  listScans,
  type DbStatsResponse,
  type DiffResult,
  type ScanSummary,
} from '../api';
import { AuthPrompt } from '../components/AuthPrompt';

export function HistoryPage() {
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [dbStats, setDbStats] = useState<DbStatsResponse | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [confirmClearCache, setConfirmClearCache] = useState(false);
  const [cacheMsg, setCacheMsg] = useState<string | null>(null);
  const [clearingCache, setClearingCache] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [authState, setAuthState] = useState<'ok' | 'missing' | 'invalid'>('ok');
  const [authTick, setAuthTick] = useState(0);

  const [oldId, setOldId] = useState('');
  const [newId, setNewId] = useState('');
  const [oldFile, setOldFile] = useState<File | null>(null);
  const [newFile, setNewFile] = useState<File | null>(null);
  const [diffMode, setDiffMode] = useState<'history' | 'upload'>('history');
  const [diffRes, setDiffRes] = useState<DiffResult | null>(null);
  const [diffErr, setDiffErr] = useState<string | null>(null);
  const [diffing, setDiffing] = useState(false);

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
      .then((required) => {
        if (cancelled) return null;
        if (required && !getApiKey()) {
          setScans([]);
          setAuthState('missing');
          setLoading(false);
          return null;
        }
        setAuthState('ok');
        return Promise.all([listScans(100), fetchDbStats().catch(() => null)]);
      })
      .then((res) => {
        if (!cancelled && res) {
          const [list, stats] = res;
          setScans(list);
          setDbStats(stats);
          const done = list.filter((s) => s.status === 'completed');
          if (done.length >= 2) {
            setOldId(done[1].id);
            setNewId(done[0].id);
          }
        }
      })
      .catch((err) => {
        if (!cancelled) {
          if (err instanceof ApiError && err.status === 401) {
            setAuthState('invalid');
          } else {
            setError(err instanceof Error ? err.message : 'Failed to load scans');
          }
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [authTick]);

  const refreshStats = () => {
    fetchDbStats()
      .then((st) => setDbStats(st))
      .catch(() => {});
  };

  const handleDelete = async (id: string) => {
    if (confirmDeleteId !== id) {
      setConfirmDeleteId(id);
      return;
    }
    try {
      await deleteScan(id);
      setScans((prev) => prev.filter((s) => s.id !== id));
      if (oldId === id) setOldId('');
      if (newId === id) setNewId('');
      setConfirmDeleteId(null);
      refreshStats();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete scan');
    }
  };

  const handleClearCache = async (expiredOnly: boolean) => {
    if (!expiredOnly && !confirmClearCache) {
      setConfirmClearCache(true);
      return;
    }
    setConfirmClearCache(false);
    setClearingCache(true);
    setCacheMsg(null);
    try {
      const res = await clearOsvCache(expiredOnly);
      setCacheMsg(`Cleared ${res.deleted} ${expiredOnly ? 'expired' : 'cached'} OSV row(s).`);
      refreshStats();
    } catch (err) {
      setCacheMsg(err instanceof Error ? err.message : 'Cache clear failed');
    } finally {
      setClearingCache(false);
    }
  };

  const runDiff = async () => {
    setDiffErr(null);
    setDiffRes(null);
    setDiffing(true);
    try {
      if (diffMode === 'history') {
        if (!oldId || !newId) throw new Error('Select two completed scans to compare.');
        setDiffRes(await diffScansById(oldId, newId));
      } else {
        if (!oldFile || !newFile) throw new Error('Choose two SBOM files (CycloneDX or SPDX).');
        setDiffRes(await diffSbomFiles(oldFile, newFile));
      }
    } catch (err) {
      setDiffErr(err instanceof Error ? err.message : 'Diff failed');
    } finally {
      setDiffing(false);
    }
  };

  const completedScans = scans.filter((s) => s.status === 'completed');

  return (
    <div className="space-y-10">
      <div className="flex flex-wrap items-end justify-between gap-3 border-b border-[var(--border)] pb-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">History &amp; diff</h1>
          <p className="mt-1 text-[13px] text-[var(--ink-secondary)]">
            Persisted scan ledger and cross-format SBOM comparison (CycloneDX ↔ SPDX).
          </p>
        </div>
        <Link to="/scan" className="btn-primary inline-flex h-8 items-center gap-1.5 rounded-[4px] px-3.5 text-xs font-medium">
          <Plus className="h-3.5 w-3.5" /> New scan
        </Link>
      </div>

      <div className="min-h-[600px] space-y-6">
        {dbStats && authState === 'ok' && (
          <div className="panel flex flex-wrap items-center justify-between gap-3 rounded-[6px] px-4 py-2.5 font-mono text-[11px]">
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[var(--ink-secondary)]">
              <span className="inline-flex items-center gap-1.5 text-[var(--ink)]">
                <Database className="h-3.5 w-3.5 text-[var(--ink-muted)]" />
                {dbStats.dialect}
              </span>
              <span className="text-[var(--ink-muted)]">{dbStats.target}</span>
              <span className="tabular">{dbStats.latency_ms} ms</span>
              <span className="tabular">scans: {dbStats.scans_count}</span>
              <span className="tabular">osv cache: {dbStats.osv_cache_count}</span>
              {dbStats.pool_size != null && <span className="tabular">pool: {dbStats.pool_size}</span>}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {cacheMsg && <span className="text-[var(--ok)]">{cacheMsg}</span>}
              <button
                type="button"
                onClick={() => handleClearCache(true)}
                disabled={clearingCache}
                className="btn-secondary h-7 rounded-[4px] px-2.5 text-[11px] disabled:opacity-50"
              >
                Prune expired
              </button>
              <button
                type="button"
                onClick={() => handleClearCache(false)}
                onBlur={() => {
                  if (confirmClearCache) setConfirmClearCache(false);
                }}
                disabled={clearingCache || dbStats.osv_cache_count === 0}
                title={confirmClearCache ? 'Click again to clear all cached OSV rows' : 'Clear all cached OSV rows'}
                className="btn-secondary h-7 rounded-[4px] px-2.5 text-[11px] disabled:opacity-50"
                style={
                  confirmClearCache
                    ? { borderColor: 'var(--danger-border)', color: 'var(--danger)' }
                    : undefined
                }
              >
                {confirmClearCache ? 'Confirm clear' : 'Clear cache'}
              </button>
            </div>
          </div>
        )}

        {loading ? (
          <div className="flex min-h-[360px] items-start gap-2 pt-4 font-mono text-xs text-[var(--ink-muted)]">
            <Loader2 className="h-4 w-4 animate-spin" /> Loading history...
          </div>
        ) : authState !== 'ok' ? (
        <AuthPrompt invalid={authState === 'invalid'} context="scan history" />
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
      ) : scans.length === 0 ? (
        <div className="panel rounded-[6px] border-dashed px-6 py-12 text-center">
          <p className="text-sm font-medium">No scans recorded yet.</p>
          <p className="mt-1 text-xs text-[var(--ink-muted)]">Run a scan to populate history and diff builds.</p>
          <Link to="/scan" className="btn-primary mt-4 inline-flex h-8 items-center rounded-[4px] px-3.5 text-xs font-medium">
            Scan a project
          </Link>
        </div>
      ) : (
        <div className="panel overflow-x-auto rounded-[6px]">
          <table className="min-w-full divide-y divide-[var(--border)] text-left text-xs">
            <thead className="bg-[var(--surface-subtle)] font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">
              <tr>
                <th className="px-4 py-2.5 font-medium">Project</th>
                <th className="px-3 py-2.5 font-medium">Source</th>
                <th className="px-3 py-2.5 font-medium">Status</th>
                <th className="px-3 py-2.5 font-medium">Policy</th>
                <th className="px-3 py-2.5 text-right font-medium">Components</th>
                <th className="px-3 py-2.5 text-right font-medium">Vulns</th>
                <th className="px-3 py-2.5 text-right font-medium">Duration</th>
                <th className="px-4 py-2.5 text-right font-medium">Timestamp</th>
                <th className="px-3 py-2.5 text-right font-medium">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border)]">
              {scans.map((s) => (
                <tr key={s.id} className="hover:bg-[var(--surface-subtle)]/60">
                  <td className="px-4 py-2.5 font-medium">
                    {s.status === 'completed' ? (
                      <Link to={`/scans/${s.id}`} className="text-[var(--accent)] hover:underline">
                        {s.root_name}
                      </Link>
                    ) : (
                      s.root_name
                    )}
                    {s.root_version && (
                      <span className="ml-1.5 font-mono text-[10px] text-[var(--ink-muted)]">v{s.root_version}</span>
                    )}
                  </td>
                  <td className="px-3 py-2.5 font-mono text-[11px] text-[var(--ink-muted)]">
                    <div className="max-w-[260px] truncate" title={s.source_label}>
                      {s.source_type}: {s.source_label}
                    </div>
                  </td>
                  <td className="px-3 py-2.5 font-mono text-[11px]">
                    <span className="inline-flex items-center gap-1.5">
                      <span
                        className="h-1.5 w-1.5 rounded-full"
                        style={{
                          backgroundColor:
                            s.status === 'completed'
                              ? 'var(--ok)'
                              : s.status === 'failed'
                                ? 'var(--danger)'
                                : 'var(--warn)',
                        }}
                      />
                      {s.status}
                    </span>
                  </td>
                  <td className="px-3 py-2.5 font-mono text-[11px]" style={{ color: s.policy_passed ? 'var(--ok)' : 'var(--danger)' }}>
                    {s.policy_passed ? 'pass' : 'fail'}
                  </td>
                  <td className="tabular px-3 py-2.5 text-right font-mono">{s.component_count}</td>
                  <td className="tabular px-3 py-2.5 text-right font-mono" style={{ color: s.vuln_count > 0 ? 'var(--danger)' : undefined }}>
                    {s.vuln_count}
                  </td>
                  <td className="tabular px-3 py-2.5 text-right font-mono text-[var(--ink-secondary)]">
                    {s.duration_ms.toFixed(1)} ms
                  </td>
                  <td className="tabular px-4 py-2.5 text-right font-mono text-[11px] text-[var(--ink-muted)]">
                    {new Date(s.created_at).toLocaleString()}
                  </td>
                  <td className="px-3 py-2.5 text-right">
                    <button
                      type="button"
                      onClick={() => handleDelete(s.id)}
                      onBlur={() => {
                        if (confirmDeleteId === s.id) setConfirmDeleteId(null);
                      }}
                      title={confirmDeleteId === s.id ? 'Click again to delete scan' : 'Delete scan'}
                      className="inline-flex h-6 items-center gap-1 rounded-[4px] border border-transparent px-1.5 font-mono text-[10px] text-[var(--ink-muted)] hover:border-[var(--danger-border)] hover:text-[var(--danger)]"
                      style={
                        confirmDeleteId === s.id
                          ? { borderColor: 'var(--danger-border)', color: 'var(--danger)' }
                          : undefined
                      }
                    >
                      <Trash2 className="h-3 w-3" />
                      {confirmDeleteId === s.id ? 'Confirm' : ''}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      </div>

      <section className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border)] pb-3">
          <h2 className="inline-flex items-center gap-2 text-[15px] font-semibold tracking-tight">
            <ArrowLeftRight className="h-4 w-4 text-[var(--ink-muted)]" /> Compare two SBOMs
          </h2>
          <div className="flex items-center gap-1 font-mono text-[11px]">
            <button
              type="button"
              onClick={() => setDiffMode('history')}
              className={`rounded-[4px] border px-2.5 py-1 transition-colors ${
                diffMode === 'history'
                  ? 'border-[var(--ink)] bg-[var(--surface)] text-[var(--ink)]'
                  : 'border-transparent text-[var(--ink-muted)] hover:text-[var(--ink)]'
              }`}
            >
              From history
            </button>
            <button
              type="button"
              onClick={() => setDiffMode('upload')}
              className={`rounded-[4px] border px-2.5 py-1 transition-colors ${
                diffMode === 'upload'
                  ? 'border-[var(--ink)] bg-[var(--surface)] text-[var(--ink)]'
                  : 'border-transparent text-[var(--ink-muted)] hover:text-[var(--ink)]'
              }`}
            >
              Upload files
            </button>
          </div>
        </div>

        <div className="panel rounded-[6px] p-5">
          <div className="grid gap-4 sm:grid-cols-2">
            {diffMode === 'history' ? (
              <>
                <label className="block space-y-1.5 text-xs">
                  <span className="block font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">Baseline scan</span>
                  <select value={oldId} onChange={(e) => setOldId(e.target.value)} className="input-field h-9 w-full rounded-[4px] px-3 text-xs">
                    <option value="">Select scan...</option>
                    {completedScans.map((s) => (
                      <option key={s.id} value={s.id}>{s.root_name} ({s.id.slice(0, 8)}) — {s.component_count} comps</option>
                    ))}
                  </select>
                </label>
                <label className="block space-y-1.5 text-xs">
                  <span className="block font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">Target scan</span>
                  <select value={newId} onChange={(e) => setNewId(e.target.value)} className="input-field h-9 w-full rounded-[4px] px-3 text-xs">
                    <option value="">Select scan...</option>
                    {completedScans.map((s) => (
                      <option key={s.id} value={s.id}>{s.root_name} ({s.id.slice(0, 8)}) — {s.component_count} comps</option>
                    ))}
                  </select>
                </label>
              </>
            ) : (
              <>
                <label className="block space-y-1.5 text-xs">
                  <span className="block font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">Baseline SBOM (CDX / SPDX)</span>
                  <input type="file" onChange={(e) => setOldFile(e.target.files?.[0] || null)} className="input-field block w-full rounded-[4px] px-3 py-1.5 text-xs" />
                </label>
                <label className="block space-y-1.5 text-xs">
                  <span className="block font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">Target SBOM (CDX / SPDX)</span>
                  <input type="file" onChange={(e) => setNewFile(e.target.files?.[0] || null)} className="input-field block w-full rounded-[4px] px-3 py-1.5 text-xs" />
                </label>
              </>
            )}
          </div>

          <div className="mt-4 flex items-center gap-3">
            <button
              type="button"
              onClick={runDiff}
              disabled={diffing}
              className="btn-primary inline-flex h-8 items-center rounded-[4px] px-4 text-xs font-medium disabled:opacity-60"
            >
              {diffing ? 'Comparing...' : 'Compute diff'}
            </button>
            {diffErr && <p className="text-xs" style={{ color: 'var(--danger)' }}>{diffErr}</p>}
          </div>

          {diffRes && (
            <div className="mt-6 space-y-5 border-t border-[var(--border)] pt-5">
              <div className="grid grid-cols-2 divide-x divide-y divide-[var(--border)] overflow-hidden rounded-[4px] border border-[var(--border)] sm:grid-cols-5 sm:divide-y-0">
                {[
                  { label: 'Added', count: diffRes.added.length, color: 'var(--ok)' },
                  { label: 'Removed', count: diffRes.removed.length, color: 'var(--danger)' },
                  { label: 'Upgraded', count: diffRes.upgraded.length, color: 'var(--accent)' },
                  { label: 'Downgraded', count: diffRes.downgraded.length, color: 'var(--warn)' },
                  { label: 'Unchanged', count: diffRes.unchanged_count, color: 'var(--ink-secondary)' },
                ].map((d) => (
                  <div key={d.label} className="px-3 py-2.5">
                    <div className="font-mono text-[10px] uppercase tracking-wider text-[var(--ink-muted)]">{d.label}</div>
                    <div className="tabular mt-0.5 text-lg font-semibold" style={{ color: d.count > 0 ? d.color : 'var(--ink-muted)' }}>
                      {d.count}
                    </div>
                  </div>
                ))}
              </div>

              <div className="grid gap-6 md:grid-cols-3 text-xs">
                <div>
                  <h3 className="border-b border-[var(--border)] pb-1.5 font-mono text-[10px] uppercase tracking-wider" style={{ color: 'var(--ok)' }}>
                    Added ({diffRes.added.length})
                  </h3>
                  <ul className="mt-2 space-y-1 font-mono text-[11px]">
                    {diffRes.added.map((x) => <li key={x.identity}>+ {x.name}@{x.version || 'UNKNOWN'}</li>)}
                    {diffRes.added.length === 0 && <li className="text-[var(--ink-muted)]">None</li>}
                  </ul>
                </div>
                <div>
                  <h3 className="border-b border-[var(--border)] pb-1.5 font-mono text-[10px] uppercase tracking-wider" style={{ color: 'var(--danger)' }}>
                    Removed ({diffRes.removed.length})
                  </h3>
                  <ul className="mt-2 space-y-1 font-mono text-[11px]">
                    {diffRes.removed.map((x) => <li key={x.identity}>- {x.name}@{x.version || 'UNKNOWN'}</li>)}
                    {diffRes.removed.length === 0 && <li className="text-[var(--ink-muted)]">None</li>}
                  </ul>
                </div>
                <div>
                  <h3 className="border-b border-[var(--border)] pb-1.5 font-mono text-[10px] uppercase tracking-wider text-[var(--accent)]">
                    Version changes ({diffRes.upgraded.length + diffRes.downgraded.length + diffRes.changed.length})
                  </h3>
                  <ul className="mt-2 space-y-1 font-mono text-[11px]">
                    {[...diffRes.upgraded, ...diffRes.downgraded, ...diffRes.changed].map((x) => (
                      <li key={x.identity}>
                        {x.name}: <span className="text-[var(--ink-muted)]">{x.old_version || '?'}</span> → {x.new_version || '?'}
                      </li>
                    ))}
                    {diffRes.upgraded.length + diffRes.downgraded.length + diffRes.changed.length === 0 && (
                      <li className="text-[var(--ink-muted)]">None</li>
                    )}
                  </ul>
                </div>
              </div>
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
