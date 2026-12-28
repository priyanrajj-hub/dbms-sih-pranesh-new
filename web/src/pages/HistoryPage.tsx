import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowLeftRight, Loader2, Plus } from 'lucide-react';
import {
  ApiError,
  diffSbomFiles,
  diffScansById,
  listScans,
  type DiffResult,
  type ScanSummary,
} from '../api';

export function HistoryPage() {
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [oldId, setOldId] = useState('');
  const [newId, setNewId] = useState('');
  const [oldFile, setOldFile] = useState<File | null>(null);
  const [newFile, setNewFile] = useState<File | null>(null);
  const [diffMode, setDiffMode] = useState<'history' | 'upload'>('history');
  const [diffRes, setDiffRes] = useState<DiffResult | null>(null);
  const [diffErr, setDiffErr] = useState<string | null>(null);
  const [diffing, setDiffing] = useState(false);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    listScans(100)
      .then((list) => {
        if (!cancelled) {
          setScans(list);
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
            setError('Unauthorized (401). Set SBOMFORGE_API_KEY via "API Key" in the top bar.');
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
  }, []);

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
    <div className="space-y-8">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Scan History &amp; SBOM Diff</h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Persisted scans stored in SQLite/PostgreSQL via SQLAlchemy. Compare any two scans or uploaded SBOM files.
          </p>
        </div>
        <Link to="/scan" className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-4 py-2 text-xs font-semibold text-white hover:bg-sky-700">
          <Plus className="h-4 w-4" /> New Scan
        </Link>
      </div>

      {loading ? (
        <div className="flex items-center gap-2 py-12 text-sm text-slate-500">
          <Loader2 className="h-4 w-4 animate-spin" /> Loading history...
        </div>
      ) : error ? (
        <div role="alert" className="rounded-xl border border-rose-300 bg-rose-50 p-5 text-sm text-rose-800 dark:border-rose-900 dark:bg-rose-950/40 dark:text-rose-200">
          {error}
        </div>
      ) : scans.length === 0 ? (
        <div className="rounded-xl border border-dashed border-slate-300 bg-white p-10 text-center dark:border-slate-700 dark:bg-slate-900">
          <p className="text-sm font-medium">No scans recorded yet.</p>
          <p className="mt-1 text-xs text-slate-500">Run your first scan to populate history and compare builds.</p>
          <Link to="/scan" className="mt-4 inline-block rounded-lg bg-sky-600 px-4 py-2 text-xs font-semibold text-white">Scan a project</Link>
        </div>
      ) : (
        <div className="overflow-x-auto rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
          <table className="min-w-full divide-y divide-slate-200 text-left text-xs dark:divide-slate-800">
            <thead className="bg-slate-50 text-[11px] uppercase tracking-wide text-slate-600 dark:bg-slate-950 dark:text-slate-400">
              <tr>
                <th className="px-4 py-3 font-semibold">Project</th>
                <th className="px-3 py-3 font-semibold">Source</th>
                <th className="px-3 py-3 font-semibold">Status</th>
                <th className="px-3 py-3 font-semibold">Components</th>
                <th className="px-3 py-3 font-semibold">Vulns</th>
                <th className="px-3 py-3 font-semibold">Duration</th>
                <th className="px-3 py-3 font-semibold">Timestamp</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {scans.map((s) => (
                <tr key={s.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/50">
                  <td className="px-4 py-2.5 font-medium">
                    {s.status === 'completed' ? (
                      <Link to={`/scans/${s.id}`} className="text-sky-700 hover:underline dark:text-sky-400">
                        {s.root_name}
                      </Link>
                    ) : (
                      s.root_name
                    )}
                  </td>
                  <td className="px-3 py-2.5 font-mono text-[11px] text-slate-500">{s.source_type}: {s.source_label.slice(0, 36)}</td>
                  <td className="px-3 py-2.5">{s.status}</td>
                  <td className="px-3 py-2.5 font-mono">{s.component_count}</td>
                  <td className="px-3 py-2.5 font-mono">{s.vuln_count}</td>
                  <td className="px-3 py-2.5 font-mono">{s.duration_ms.toFixed(1)} ms</td>
                  <td className="px-3 py-2.5 font-mono text-slate-500">{new Date(s.created_at).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <section className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="inline-flex items-center gap-2 text-lg font-semibold">
            <ArrowLeftRight className="h-4 w-4 text-sky-600" /> Compare Two SBOMs
          </h2>
          <div className="inline-flex rounded-lg bg-slate-100 p-1 text-xs dark:bg-slate-950">
            <button type="button" onClick={() => setDiffMode('history')} className={`rounded px-2.5 py-1 ${diffMode === 'history' ? 'bg-white shadow-sm dark:bg-slate-800' : ''}`}>From History</button>
            <button type="button" onClick={() => setDiffMode('upload')} className={`rounded px-2.5 py-1 ${diffMode === 'upload' ? 'bg-white shadow-sm dark:bg-slate-800' : ''}`}>Upload Files</button>
          </div>
        </div>

        <div className="mt-4 grid gap-4 sm:grid-cols-2">
          {diffMode === 'history' ? (
            <>
              <label className="space-y-1 text-xs">
                <span className="font-medium">Baseline scan</span>
                <select value={oldId} onChange={(e) => setOldId(e.target.value)} className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 dark:border-slate-700 dark:bg-slate-950">
                  <option value="">Select scan...</option>
                  {completedScans.map((s) => (
                    <option key={s.id} value={s.id}>{s.root_name} ({s.id.slice(0, 8)}) — {s.component_count} comps</option>
                  ))}
                </select>
              </label>
              <label className="space-y-1 text-xs">
                <span className="font-medium">Target scan</span>
                <select value={newId} onChange={(e) => setNewId(e.target.value)} className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 dark:border-slate-700 dark:bg-slate-950">
                  <option value="">Select scan...</option>
                  {completedScans.map((s) => (
                    <option key={s.id} value={s.id}>{s.root_name} ({s.id.slice(0, 8)}) — {s.component_count} comps</option>
                  ))}
                </select>
              </label>
            </>
          ) : (
            <>
              <label className="space-y-1 text-xs">
                <span className="font-medium">Baseline SBOM (CDX/SPDX)</span>
                <input type="file" onChange={(e) => setOldFile(e.target.files?.[0] || null)} className="block w-full text-xs" />
              </label>
              <label className="space-y-1 text-xs">
                <span className="font-medium">Target SBOM (CDX/SPDX)</span>
                <input type="file" onChange={(e) => setNewFile(e.target.files?.[0] || null)} className="block w-full text-xs" />
              </label>
            </>
          )}
        </div>

        <button
          type="button"
          onClick={runDiff}
          disabled={diffing}
          className="mt-4 rounded-lg bg-sky-600 px-4 py-2 text-xs font-semibold text-white hover:bg-sky-700 disabled:opacity-60"
        >
          {diffing ? 'Comparing...' : 'Compute Diff'}
        </button>

        {diffErr && <p className="mt-3 text-xs text-rose-600">{diffErr}</p>}

        {diffRes && (
          <div className="mt-6 space-y-4">
            <div className="grid grid-cols-2 gap-2 text-center text-xs sm:grid-cols-5">
              <div className="rounded-lg bg-emerald-50 p-3 dark:bg-emerald-950/40"><div className="text-lg font-bold text-emerald-700 dark:text-emerald-300">{diffRes.added.length}</div>Added</div>
              <div className="rounded-lg bg-rose-50 p-3 dark:bg-rose-950/40"><div className="text-lg font-bold text-rose-700 dark:text-rose-300">{diffRes.removed.length}</div>Removed</div>
              <div className="rounded-lg bg-sky-50 p-3 dark:bg-sky-950/40"><div className="text-lg font-bold text-sky-700 dark:text-sky-300">{diffRes.upgraded.length}</div>Upgraded</div>
              <div className="rounded-lg bg-amber-50 p-3 dark:bg-amber-950/40"><div className="text-lg font-bold text-amber-700 dark:text-amber-300">{diffRes.downgraded.length}</div>Downgraded</div>
              <div className="rounded-lg bg-slate-100 p-3 dark:bg-slate-800"><div className="text-lg font-bold">{diffRes.unchanged_count}</div>Unchanged</div>
            </div>

            <div className="grid gap-4 md:grid-cols-3 text-xs">
              <div>
                <h3 className="font-semibold text-emerald-700 dark:text-emerald-400">Added</h3>
                <ul className="mt-1 space-y-1 font-mono">
                  {diffRes.added.map((x) => <li key={x.identity}>+ {x.name}@{x.version || 'UNKNOWN'}</li>)}
                  {diffRes.added.length === 0 && <li className="text-slate-400">None</li>}
                </ul>
              </div>
              <div>
                <h3 className="font-semibold text-rose-700 dark:text-rose-400">Removed</h3>
                <ul className="mt-1 space-y-1 font-mono">
                  {diffRes.removed.map((x) => <li key={x.identity}>- {x.name}@{x.version || 'UNKNOWN'}</li>)}
                  {diffRes.removed.length === 0 && <li className="text-slate-400">None</li>}
                </ul>
              </div>
              <div>
                <h3 className="font-semibold text-sky-700 dark:text-sky-400">Version Changes</h3>
                <ul className="mt-1 space-y-1 font-mono">
                  {[...diffRes.upgraded, ...diffRes.downgraded, ...diffRes.changed].map((x) => (
                    <li key={x.identity}>{x.name}: {x.old_version || '?'} → {x.new_version || '?'}</li>
                  ))}
                  {diffRes.upgraded.length + diffRes.downgraded.length + diffRes.changed.length === 0 && (
                    <li className="text-slate-400">None</li>
                  )}
                </ul>
              </div>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
